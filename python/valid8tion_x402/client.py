"""Pre-payment liveness circuit breaker and trust layer client for Base AI agents.

Read-only by default. The client never holds funds or signing keys.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Union
from urllib.parse import urlparse

import httpx

from .attribution import integrator_headers
from .safe_url import (
    SafeUrlError,
    assert_public_https_origin,
    assert_resolved_public,
    is_first_party_host,
    bounded_timeout,
    reject_oversized,
)

DEFAULT_BASE_URL = "https://quicksilveralgo.com"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MIN_HEALTH_SCORE = 60

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
DEAD_STATUSES = frozenset({"offline", "unreachable", "down", "no endpoints"})
_DEGRADED_STATUS = "degraded"
_ACCEPTED_FIELD_ALIASES = (
    ("pay_to", ("payTo", "pay_to", "recipient")),
    ("amount", ("amount", "maxAmountRequired", "max_amount_required")),
    ("max_timeout_seconds", ("maxTimeoutSeconds", "max_timeout_seconds")),
    ("network", ("network", "chainId")),
    ("asset", ("asset",)),
    ("scheme", ("scheme",)),
    ("resource", ("resource", "resourceUrl", "resource_url")),
)


class Valid8Error(Exception):
    """Raised when the Valid8 API returns an error response."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        code: Optional[str] = None,
        payload: Optional[Any] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.payload = payload


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_agent_id(agent_id: Union[int, str]) -> str:
    if isinstance(agent_id, bool):
        raise ValueError("agent_id must be a non-negative integer")
    if isinstance(agent_id, int):
        if agent_id < 0:
            raise ValueError("agent_id must be a non-negative integer")
        return str(agent_id)
    if isinstance(agent_id, str):
        trimmed = agent_id.strip()
        if trimmed.isdigit():
            return str(int(trimmed))
    raise ValueError("agent_id must be a non-negative integer")


def _normalize_address(address: Any) -> Optional[str]:
    if not isinstance(address, str):
        return None
    trimmed = address.strip()
    return trimmed.lower() if ADDRESS_RE.match(trimmed) else None


def _header_value(headers: Mapping[str, Any], name: str) -> Optional[str]:
    try:
        value = headers.get(name)
    except Exception:
        value = None
    if isinstance(value, str) and value.strip():
        return value.strip()
    target = name.lower()
    for key, raw in headers.items():
        if str(key).lower() == target and isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _decode_base64_json(raw: str) -> Any:
    cleaned = "".join(raw.split())
    padding = "=" * (-len(cleaned) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder((cleaned + padding).encode("ascii"))
            return json.loads(decoded.decode("utf-8"))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
    return None


def decode_payment_header(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """Decode a PAYMENT-REQUIRED or PAYMENT-RESPONSE header (plain or base64 JSON)."""
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    try:
        direct = json.loads(text)
    except ValueError:
        direct = None
    if isinstance(direct, dict):
        return direct
    decoded = _decode_base64_json(text)
    return decoded if isinstance(decoded, dict) else None


def _payment_header(
    headers: Mapping[str, Any], names: tuple[str, ...]
) -> Optional[Dict[str, Any]]:
    for name in names:
        parsed = decode_payment_header(_header_value(headers, name))
        if parsed is not None:
            return parsed
    return None


def _first_accept(requirements: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(requirements, dict):
        return {}
    accepts = requirements.get("accepts")
    if isinstance(accepts, list) and accepts:
        first = accepts[0]
        if isinstance(first, dict):
            return first
    return requirements


def _read_field(record: Dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = record.get(key)
        if value is not None and value != "":
            return value
    return None


def _parse_requirements(requirements: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    first = _first_accept(requirements)
    parsed: Dict[str, Any] = {}
    for out_key, aliases in _ACCEPTED_FIELD_ALIASES:
        parsed[out_key] = _read_field(first, aliases)
    if parsed["pay_to"] is not None:
        parsed["pay_to"] = str(parsed["pay_to"])
    if parsed["amount"] is not None:
        parsed["amount"] = str(parsed["amount"])
    parsed["description"] = None
    if requirements is not None:
        if parsed["resource"] is None:
            parsed["resource"] = _read_field(requirements, ("resource", "resourceUrl", "resource_url"))
        parsed["description"] = requirements.get("description")
    accepts = requirements.get("accepts") if isinstance(requirements, dict) else None
    parsed["accepts"] = accepts if isinstance(accepts, list) else ([first] if first else [])
    return parsed


def _extract_extensions(requirements: Optional[Dict[str, Any]], body: Any) -> Dict[str, Any]:
    raw: Dict[str, Any] = {}
    if isinstance(requirements, dict) and isinstance(requirements.get("extensions"), dict):
        raw = requirements["extensions"]
    elif isinstance(body, dict) and isinstance(body.get("extensions"), dict):
        raw = body["extensions"]
    return {
        "bazaar": raw.get("bazaar"),
        "builder_code": raw.get("builder-code", raw.get("builder_code")),
        "offer_receipt": raw.get("offer-receipt", raw.get("offer_receipt")),
        "raw": dict(raw),
    }


def _error_details(body: Any) -> tuple[Optional[str], Optional[str]]:
    if not isinstance(body, dict):
        return None, None
    code: Optional[str] = None
    message: Optional[str] = None
    error = body.get("error")
    if isinstance(error, dict):
        raw_code = error.get("code")
        raw_message = error.get("message")
        code = str(raw_code) if raw_code is not None else None
        message = str(raw_message) if raw_message is not None else None
    elif isinstance(error, str):
        code = error
    raw_message = body.get("message")
    if raw_message is not None and message is None:
        message = str(raw_message)
    return code, message


def parse_precheck_response(
    *,
    status_code: int,
    headers: Mapping[str, Any],
    body: Any,
    base_url: str = DEFAULT_BASE_URL,
    agent_id: Union[int, str] = "",
) -> Dict[str, Any]:
    """Parse a Valid8 precheck response, including 402 payment requirements and extensions."""
    payment_required = _payment_header(headers, ("PAYMENT-REQUIRED", "X-PAYMENT-REQUIRED"))
    payment_response = _payment_header(headers, ("PAYMENT-RESPONSE", "X-PAYMENT-RESPONSE"))
    requires_payment = status_code == 402
    requirements = (
        payment_required
        if payment_required is not None
        else (body if requires_payment and isinstance(body, dict) else None)
    )
    parsed_requirements = _parse_requirements(requirements) if requirements is not None else _parse_requirements(None)
    extensions = _extract_extensions(requirements, body)
    tiers = body.get("vld8Tiers") if isinstance(body, dict) else None
    normalized_id: Union[int, str] = agent_id
    try:
        normalized_id = int(_normalize_agent_id(agent_id))
    except ValueError:
        normalized_id = agent_id
    return {
        "agent_id": normalized_id,
        "url": f"{base_url.rstrip('/')}/api/x402/precheck/{normalized_id}",
        "status_code": status_code,
        "requires_payment": requires_payment,
        "scheme": parsed_requirements["scheme"],
        "network": parsed_requirements["network"],
        "asset": parsed_requirements["asset"],
        "amount": parsed_requirements["amount"],
        "pay_to": parsed_requirements["pay_to"],
        "resource": parsed_requirements["resource"],
        "description": parsed_requirements["description"],
        "max_timeout_seconds": parsed_requirements["max_timeout_seconds"],
        "accepts": parsed_requirements["accepts"],
        "extensions": extensions,
        "bazaar": extensions["bazaar"],
        "builder_code": extensions["builder_code"],
        "offer_receipt": extensions["offer_receipt"],
        "requirements": requirements,
        "payment_response": payment_response,
        "vld8_tiers": tiers,
        "body": body,
    }


def _parse_json(response: httpx.Response) -> Any:
    if not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        return None


def _raise_for_error(response: httpx.Response, body: Any) -> None:
    if response.is_success:
        return
    code, message = _error_details(body)
    text = message or f"Valid8 API returned HTTP {response.status_code}"
    raise Valid8Error(text, status_code=response.status_code, code=code, payload=body)


def _unwrap_health_body(body: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(body, dict):
        return None
    for key in ("data", "agent", "health"):
        nested = body.get(key)
        if isinstance(nested, dict):
            return nested
    return body


def _as_number(value: Any) -> Optional[float]:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and number not in (float("inf"), float("-inf")) else None


def _normalize_decision(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    decision = value.strip().upper()
    if decision == "GO":
        return "NO_KNOWN_ISSUES"
    if decision == "CAUTION":
        return "REVIEW"
    if decision == "AVOID":
        return "BLOCK"
    return decision or None


def _parse_health(agent_id: str, body: Any) -> Optional[Dict[str, Any]]:
    record = _unwrap_health_body(body)
    if record is None:
        return None
    score = _as_number(record.get("score"))
    status_raw = _read_field(record, ("status", "statusLabel", "status_label", "health"))
    status = status_raw if isinstance(status_raw, str) else None
    decision = _normalize_decision(record.get("decision", record.get("verdict")))
    offer_check = record.get("offerCheck") if isinstance(record.get("offerCheck"), dict) else {}
    wallet = (
        _normalize_address(record.get("agentWallet"))
        or _normalize_address(record.get("agent_wallet"))
        or _normalize_address(record.get("payTo"))
        or _normalize_address(record.get("pay_to"))
        or _normalize_address(offer_check.get("payTo"))
    )
    pay_to_match = record.get("payToMatch", offer_check.get("matchesAgentWallet"))
    reasons = []
    raw_reasons = record.get("reasons")
    if isinstance(raw_reasons, list):
        reasons = [str(item).strip() for item in raw_reasons if isinstance(item, str) and item.strip()]
    spoofed = (
        record.get("spoofed") is True
        or record.get("payToMismatch") is True
        or record.get("agentWalletBinding") == "mismatch"
    )
    pay_to_mismatch = (
        spoofed
        or pay_to_match is False
        or (
            decision == "BLOCK"
            and any(re.search(r"payto|spoof|mismatch", reason, re.IGNORECASE) for reason in reasons)
        )
    )
    return {
        "agentId": agent_id,
        "score": score,
        "status": status,
        "decision": decision,
        "spoofed": spoofed,
        "payToMismatch": pay_to_mismatch,
        "wallet": wallet,
        "reasons": reasons,
    }


def _decide_guard(
    *,
    agent_id: Optional[str],
    snapshot: Optional[Dict[str, Any]],
    failure_reason: str,
    allow_degraded: bool,
    min_health_score: float,
    pay_to: Optional[str],
) -> Dict[str, Any]:
    checked_at = _utc_now_iso()
    details: Dict[str, Any] = {
        "agentId": agent_id,
        "checkedAt": checked_at,
        "minHealthScore": min_health_score,
        "allowDegraded": allow_degraded,
        "cached": False,
    }
    if snapshot:
        if snapshot.get("status") is not None:
            details["status"] = snapshot["status"]
        if snapshot.get("score") is not None:
            details["healthScore"] = snapshot["score"]
        if snapshot.get("decision") is not None:
            details["decision"] = snapshot["decision"]
        if snapshot.get("wallet") is not None:
            details["verifiedPayTo"] = snapshot["wallet"]

    def result(allow: bool, reason: str) -> Dict[str, Any]:
        return {"allow": allow, "reason": reason, "details": details}

    if not agent_id:
        return result(False, "agent_unresolved")
    if snapshot is None:
        return result(False, failure_reason)
    if snapshot.get("spoofed") or snapshot.get("payToMismatch"):
        return result(False, "pay_to_mismatch")
    status_lower = (snapshot.get("status") or "").strip().lower()
    if status_lower in DEAD_STATUSES:
        return result(False, "status_blocked")
    if status_lower == _DEGRADED_STATUS and not allow_degraded:
        return result(False, "status_blocked")
    if snapshot.get("decision") == "BLOCK":
        return result(False, "agent_blocked")
    if pay_to:
        expected = _normalize_address(pay_to)
        wallet = snapshot.get("wallet")
        if expected and wallet and wallet != expected:
            return result(False, "pay_to_mismatch")
    score = snapshot.get("score")
    if score is None:
        return result(False, "health_score_unavailable")
    if score < min_health_score:
        return result(False, "health_below_minimum")
    return result(True, "allowed")


class _BaseValid8Client:
    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        headers: Optional[Mapping[str, str]] = None,
        integrator: Optional[str] = None,
    ) -> None:
        self.base_url = assert_public_https_origin(base_url or DEFAULT_BASE_URL)
        self.timeout = bounded_timeout(timeout, DEFAULT_TIMEOUT)
        self.headers = {**integrator_headers(integrator), **(dict(headers) if headers else {})}
        self._resolve_dns = False

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _ensure_public_dns(self) -> None:
        if not self._resolve_dns:
            return
        host = urlparse(self.base_url).hostname or ""
        if not is_first_party_host(host):
            assert_resolved_public(host)
        self._resolve_dns = False


class Valid8Client(_BaseValid8Client):
    """Synchronous Valid8 client.

    Accepts an optional httpx transport for tests or custom networking.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        headers: Optional[Mapping[str, str]] = None,
        transport: Optional[httpx.BaseTransport] = None,
        integrator: Optional[str] = None,
    ) -> None:
        super().__init__(base_url=base_url, timeout=timeout, headers=headers, integrator=integrator)
        self._resolve_dns = transport is None
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout,
            headers=self.headers,
            transport=transport,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "Valid8Client":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Any] = None,
        accept_payment_required: bool = False,
    ) -> httpx.Response:
        try:
            self._ensure_public_dns()
        except SafeUrlError as exc:
            raise Valid8Error("Valid8 request URL was rejected.", code=exc.code) from exc
        response = self._client.request(
            method,
            self._url(path),
            params=params,
            json=json_body,
            headers={"accept": "application/json"},
            timeout=self.timeout,
        )
        reject_oversized(response)
        if accept_payment_required and response.status_code == 402:
            return response
        body = _parse_json(response)
        _raise_for_error(response, body)
        return response

    def get_agent_precheck_quote(self, agent_id: Union[int, str]) -> Dict[str, Any]:
        normalized = _normalize_agent_id(agent_id)
        response = self._request(
            "GET",
            f"/api/x402/precheck/{normalized}",
            accept_payment_required=True,
        )
        body = _parse_json(response)
        if response.status_code not in (200, 402):
            _raise_for_error(response, body)
        return parse_precheck_response(
            status_code=response.status_code,
            headers=response.headers,
            body=body,
            base_url=self.base_url,
            agent_id=normalized,
        )

    def check_vld8_tier(self, address: str) -> Dict[str, Any]:
        if not isinstance(address, str) or not ADDRESS_RE.match(address.strip()):
            raise ValueError("address must be a 0x-prefixed 40-character EVM address")
        response = self._request(
            "GET",
            "/api/v1/vld8/tier",
            params={"address": address.strip().lower()},
        )
        body = _parse_json(response)
        if not isinstance(body, dict):
            raise Valid8Error("Unexpected tier response", status_code=response.status_code, payload=body)
        return body

    def get_weekly_report(self) -> Dict[str, Any]:
        response = self._request("GET", "/api/v1/reports/weekly")
        body = _parse_json(response)
        if not isinstance(body, dict):
            raise Valid8Error("Unexpected weekly report response", status_code=response.status_code, payload=body)
        return body

    def submit_non_delivery_proof(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        response = self._request("POST", "/api/x402/non-delivery", json_body=dict(payload))
        body = _parse_json(response)
        if not isinstance(body, dict):
            raise Valid8Error("Unexpected non-delivery response", status_code=response.status_code, payload=body)
        return body

    def _fetch_health(self, agent_id: str) -> tuple[Optional[Dict[str, Any]], str]:
        try:
            self._ensure_public_dns()
            response = self._client.get(
                self._url(f"/api/v1/agents/{agent_id}/health"),
                headers={"accept": "application/json"},
                timeout=self.timeout,
            )
            reject_oversized(response)
            if response.status_code == 404:
                response = self._client.get(
                    self._url(f"/api/v1/agents/{agent_id}"),
                    headers={"accept": "application/json"},
                    timeout=self.timeout,
                )
                reject_oversized(response)
        except (httpx.HTTPError, SafeUrlError, TimeoutError, OSError):
            return None, "health_unavailable"
        if response.status_code == 404:
            return None, "agent_not_found"
        if not response.is_success:
            return None, "health_unavailable"
        body = _parse_json(response)
        snapshot = _parse_health(agent_id, body)
        if snapshot is None:
            return None, "invalid_health_response"
        return snapshot, "health_unavailable"

    def facilitator_pre_settle_guard(
        self,
        agent_id: Union[int, str],
        allow_degraded: bool = False,
        *,
        min_health_score: float = DEFAULT_MIN_HEALTH_SCORE,
        pay_to: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fail-closed pre-settlement guard. Returns {"allow", "reason", "details"}."""
        try:
            normalized = _normalize_agent_id(agent_id)
        except ValueError:
            return _decide_guard(
                agent_id=None,
                snapshot=None,
                failure_reason="agent_unresolved",
                allow_degraded=allow_degraded,
                min_health_score=min_health_score,
                pay_to=pay_to,
            )
        snapshot, failure_reason = self._fetch_health(normalized)
        return _decide_guard(
            agent_id=normalized,
            snapshot=snapshot,
            failure_reason=failure_reason,
            allow_degraded=allow_degraded,
            min_health_score=min_health_score,
            pay_to=pay_to,
        )


class AsyncValid8Client(_BaseValid8Client):
    """Asynchronous Valid8 client for FastAPI, AsyncIO, and async agent runtimes."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        headers: Optional[Mapping[str, str]] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        integrator: Optional[str] = None,
    ) -> None:
        super().__init__(base_url=base_url, timeout=timeout, headers=headers, integrator=integrator)
        self._resolve_dns = transport is None
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self.timeout,
            headers=self.headers,
            transport=transport,
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncValid8Client":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Any] = None,
        accept_payment_required: bool = False,
    ) -> httpx.Response:
        try:
            self._ensure_public_dns()
        except SafeUrlError as exc:
            raise Valid8Error("Valid8 request URL was rejected.", code=exc.code) from exc
        response = await self._client.request(
            method,
            self._url(path),
            params=params,
            json=json_body,
            headers={"accept": "application/json"},
            timeout=self.timeout,
        )
        reject_oversized(response)
        if accept_payment_required and response.status_code == 402:
            return response
        body = _parse_json(response)
        _raise_for_error(response, body)
        return response

    async def get_agent_precheck_quote(self, agent_id: Union[int, str]) -> Dict[str, Any]:
        normalized = _normalize_agent_id(agent_id)
        response = await self._request(
            "GET",
            f"/api/x402/precheck/{normalized}",
            accept_payment_required=True,
        )
        body = _parse_json(response)
        if response.status_code not in (200, 402):
            _raise_for_error(response, body)
        return parse_precheck_response(
            status_code=response.status_code,
            headers=response.headers,
            body=body,
            base_url=self.base_url,
            agent_id=normalized,
        )

    async def check_vld8_tier(self, address: str) -> Dict[str, Any]:
        if not isinstance(address, str) or not ADDRESS_RE.match(address.strip()):
            raise ValueError("address must be a 0x-prefixed 40-character EVM address")
        response = await self._request(
            "GET",
            "/api/v1/vld8/tier",
            params={"address": address.strip().lower()},
        )
        body = _parse_json(response)
        if not isinstance(body, dict):
            raise Valid8Error("Unexpected tier response", status_code=response.status_code, payload=body)
        return body

    async def get_weekly_report(self) -> Dict[str, Any]:
        response = await self._request("GET", "/api/v1/reports/weekly")
        body = _parse_json(response)
        if not isinstance(body, dict):
            raise Valid8Error("Unexpected weekly report response", status_code=response.status_code, payload=body)
        return body

    async def submit_non_delivery_proof(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        response = await self._request("POST", "/api/x402/non-delivery", json_body=dict(payload))
        body = _parse_json(response)
        if not isinstance(body, dict):
            raise Valid8Error("Unexpected non-delivery response", status_code=response.status_code, payload=body)
        return body

    async def _fetch_health(self, agent_id: str) -> tuple[Optional[Dict[str, Any]], str]:
        try:
            self._ensure_public_dns()
            response = await self._client.get(
                self._url(f"/api/v1/agents/{agent_id}/health"),
                headers={"accept": "application/json"},
                timeout=self.timeout,
            )
            reject_oversized(response)
            if response.status_code == 404:
                response = await self._client.get(
                    self._url(f"/api/v1/agents/{agent_id}"),
                    headers={"accept": "application/json"},
                    timeout=self.timeout,
                )
                reject_oversized(response)
        except (httpx.HTTPError, SafeUrlError, TimeoutError, OSError):
            return None, "health_unavailable"
        if response.status_code == 404:
            return None, "agent_not_found"
        if not response.is_success:
            return None, "health_unavailable"
        body = _parse_json(response)
        snapshot = _parse_health(agent_id, body)
        if snapshot is None:
            return None, "invalid_health_response"
        return snapshot, "health_unavailable"

    async def facilitator_pre_settle_guard(
        self,
        agent_id: Union[int, str],
        allow_degraded: bool = False,
        *,
        min_health_score: float = DEFAULT_MIN_HEALTH_SCORE,
        pay_to: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fail-closed pre-settlement guard. Returns {"allow", "reason", "details"}."""
        try:
            normalized = _normalize_agent_id(agent_id)
        except ValueError:
            return _decide_guard(
                agent_id=None,
                snapshot=None,
                failure_reason="agent_unresolved",
                allow_degraded=allow_degraded,
                min_health_score=min_health_score,
                pay_to=pay_to,
            )
        snapshot, failure_reason = await self._fetch_health(normalized)
        return _decide_guard(
            agent_id=normalized,
            snapshot=snapshot,
            failure_reason=failure_reason,
            allow_degraded=allow_degraded,
            min_health_score=min_health_score,
            pay_to=pay_to,
        )
