"""One-line circuit breaker wrapper over an existing fetch or HTTP client.

Read-only by default. The wrapper never holds funds or signing keys.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
from urllib.parse import parse_qs, urlparse

from .client import (
    DEFAULT_BASE_URL,
    DEFAULT_MIN_HEALTH_SCORE,
    _decide_guard,
    _normalize_agent_id,
    _parse_health,
)
from .safe_url import (
    SafeUrlError,
    assert_public_https_origin,
    assert_public_https_url,
    bounded_timeout,
    reject_oversized,
)

DEFAULT_API_TIMEOUT = 8.0
DEFAULT_TARGET_TIMEOUT = 30.0
_MAX_SAFE_AGENT_ID = 9007199254740991

BATCH_PRECHECK_MAX_IDS = 50
_HEALTH_PATH_RE = re.compile(r"/(?:agents?)/(\d+)(?:/|$)", re.IGNORECASE)
_UNKNOWN_REASONS = frozenset(
    {
        "agent_unresolved",
        "health_unavailable",
        "agent_not_found",
        "invalid_health_response",
        "health_score_unavailable",
    }
)


class Valid8CircuitBreakerError(Exception):
    """Raised when the circuit breaker blocks or cannot confirm a target."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "agent_blocked",
        agent_id: Optional[str] = None,
        status: Optional[str] = None,
        decision: str = "BLOCK",
        reason_codes: Optional[Sequence[str]] = None,
        freshness: Optional[str] = None,
        reasons: Optional[Sequence[str]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.agent_id = agent_id
        self.status = status
        self.decision = decision
        self.reason_codes = list(reason_codes or [])
        self.freshness = freshness
        self.reasons = list(reasons or [])

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": "Valid8CircuitBreakerError",
            "code": self.code,
            "message": str(self),
            "agentId": self.agent_id,
            "status": self.status,
            "decision": self.decision,
            "reasonCodes": list(self.reason_codes),
            "freshness": self.freshness,
            "reasons": list(self.reasons),
        }


def _status_code(response: Any) -> int:
    for attr in ("status_code", "status"):
        value = getattr(response, attr, None)
        if isinstance(value, int):
            return value
    return 0


def _response_json(response: Any) -> Any:
    try:
        return response.json()
    except Exception:
        pass
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)) and content:
        import json

        try:
            return json.loads(content.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _is_async_client(value: Any) -> bool:
    module = type(value).__module__
    return module.endswith("valid8tion_x402.client") and type(value).__name__.startswith("Async")


def _normalize_agent_id_list(values: Any) -> Optional[List[str]]:
    if not isinstance(values, (list, tuple)) or len(values) == 0:
        return None
    ids: List[str] = []
    for value in values:
        try:
            normalized = _normalize_agent_id(value)
        except ValueError:
            return None
        if normalized not in ids:
            ids.append(normalized)
    return ids or None


def _agent_id_from_url(raw_url: str) -> Optional[str]:
    try:
        parsed = urlparse(raw_url)
    except Exception:
        return None
    query = parse_qs(parsed.query)
    for key in ("agentId", "agent_id", "agent"):
        for value in query.get(key, []):
            try:
                return _normalize_agent_id(value)
            except ValueError:
                continue
    match = _HEALTH_PATH_RE.search(parsed.path)
    if match:
        try:
            return _normalize_agent_id(match.group(1))
        except ValueError:
            return None
    return None


def _uses_httpx_timeout(value: Any) -> bool:
    module = type(value).__module__
    if module.startswith("httpx"):
        return True
    client = getattr(value, "_client", None)
    return type(client).__module__.startswith("httpx") if client is not None else False


def _call_bounded(fn: Callable[[], Any], timeout: float, use_native_timeout: bool) -> Any:
    if use_native_timeout:
        return fn()
    box: Dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = fn()
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError("valid8_request_timeout")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _batch_agent_id(agent_id: str) -> int:
    value = int(agent_id)
    if value > _MAX_SAFE_AGENT_ID:
        raise ValueError("agent_id_range")
    return value


def with_valid8_circuit_breaker(
    fetch_or_client: Any,
    batch: bool = True,
    *,
    fail_closed: bool = True,
    base_url: str = DEFAULT_BASE_URL,
    min_health_score: float = DEFAULT_MIN_HEALTH_SCORE,
    on_warning: Optional[Callable[[Dict[str, Any]], None]] = None,
    precheck_headers: Optional[Mapping[str, str]] = None,
    integrator: Optional[str] = None,
    request_timeout: float = DEFAULT_API_TIMEOUT,
    target_timeout: float = DEFAULT_TARGET_TIMEOUT,
) -> Callable[..., Any]:
    """Wrap a fetch function or HTTP client with a Valid8 pre-payment check.

    Before the wrapped request runs, the wrapper reads live Valid8 health for one
    agent, or calls POST {base_url}/api/x402/precheck/batch with {"agentIds": [...]}
    when ``batch`` is true and ``agent_ids`` are passed. Lists larger than 50 split
    into chunks of 50. The original response is returned unchanged when allowed.
    """
    if not callable(fetch_or_client) and not hasattr(fetch_or_client, "request") and not hasattr(
        fetch_or_client, "_client"
    ):
        raise TypeError("with_valid8_circuit_breaker requires a fetch callable or HTTP client.")
    if _is_async_client(fetch_or_client):
        raise TypeError(
            "with_valid8_circuit_breaker supports sync clients and fetch callables."
        )

    root = assert_public_https_origin(base_url or DEFAULT_BASE_URL)
    from .attribution import integrator_headers

    headers = {**dict(precheck_headers or {}), **integrator_headers(integrator)}
    api_timeout = bounded_timeout(request_timeout, DEFAULT_API_TIMEOUT)
    seller_timeout = bounded_timeout(target_timeout, DEFAULT_TARGET_TIMEOUT)
    native_timeout = _uses_httpx_timeout(fetch_or_client)

    def warn(payload: Dict[str, Any]) -> None:
        if on_warning is not None:
            on_warning(payload)
        else:
            print(
                "[valid8tion-x402] "
                f"{payload.get('code')}: {payload.get('message')}"
            )

    def transport(
        method: str,
        url: str,
        *,
        json_body: Any = None,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        assert_public_https_url(url)
        request_headers = {"accept": "application/json", **headers, **dict(extra_headers or {})}
        kwargs: Dict[str, Any] = {
            "headers": request_headers,
            "timeout": api_timeout,
            "follow_redirects": False,
        }
        if json_body is not None:
            kwargs["json"] = json_body

        def send() -> Any:
            if callable(fetch_or_client):
                return fetch_or_client(url, method=method, **kwargs)
            if hasattr(fetch_or_client, "request"):
                return fetch_or_client.request(method, url, **kwargs)
            return fetch_or_client._client.request(method, url, **kwargs)

        response = _call_bounded(send, api_timeout, native_timeout)
        reject_oversized(response)
        return response

    def call_target(url: str, kwargs: Dict[str, Any]) -> Any:
        assert_public_https_url(url)
        kwargs.setdefault("timeout", seller_timeout)
        kwargs.setdefault("follow_redirects", False)

        def send() -> Any:
            if callable(fetch_or_client):
                return fetch_or_client(url, **kwargs)
            method = str(kwargs.pop("method", "GET"))
            if hasattr(fetch_or_client, "request"):
                return fetch_or_client.request(method, url, **kwargs)
            return fetch_or_client._client.request(method, url, **kwargs)

        response = _call_bounded(send, seller_timeout, native_timeout)
        reject_oversized(response)
        return response

    def fail(
        *,
        code: str,
        message: str,
        decision: str,
        agent_id: Optional[str] = None,
        status: Optional[str] = None,
        reason_codes: Optional[Sequence[str]] = None,
        reasons: Optional[Sequence[str]] = None,
        fail_closed_for_call: bool,
    ) -> None:
        error = Valid8CircuitBreakerError(
            message,
            code=code,
            agent_id=agent_id,
            status=status,
            decision=decision,
            reason_codes=reason_codes,
            freshness=None,
            reasons=reasons,
        )
        if fail_closed_for_call:
            raise error
        warn(
            {
                "code": code,
                "message": message,
                "agentId": agent_id,
                "details": {"decision": decision, "reasons": list(reasons or [])},
            }
        )

    def fetch_health(agent_id: str) -> tuple[Optional[Dict[str, Any]], str]:
        try:
            response = transport("GET", f"{root}/api/v1/agents/{agent_id}/health")
            if _status_code(response) == 404:
                response = transport("GET", f"{root}/api/v1/agents/{agent_id}")
        except Exception:
            return None, "health_unavailable"
        status = _status_code(response)
        if status == 404:
            return None, "agent_not_found"
        if not (200 <= status < 300):
            return None, "health_unavailable"
        body = _response_json(response)
        snapshot = _parse_health(agent_id, body)
        if snapshot is None:
            return None, "invalid_health_response"
        return snapshot, "health_unavailable"

    def run_batch(agent_ids: List[str], fail_closed_for_call: bool) -> None:
        blocked: List[Dict[str, Any]] = []
        unknown: List[Dict[str, Any]] = []
        for offset in range(0, len(agent_ids), BATCH_PRECHECK_MAX_IDS):
            chunk = agent_ids[offset : offset + BATCH_PRECHECK_MAX_IDS]
            try:
                encoded = [_batch_agent_id(agent_id) for agent_id in chunk]
            except ValueError:
                fail(
                    code="agent_unresolved",
                    message="An agent ID is outside the integer range accepted by the batch precheck.",
                    decision="UNKNOWN",
                    reason_codes=list(chunk),
                    reasons=list(chunk),
                    fail_closed_for_call=fail_closed_for_call,
                )
                if not fail_closed_for_call:
                    continue
                return
            try:
                response = transport(
                    "POST",
                    f"{root}/api/x402/precheck/batch",
                    json_body={"agentIds": encoded},
                    extra_headers={"content-type": "application/json"},
                )
            except Exception:
                fail(
                    code="health_unavailable",
                    message="Valid8 batch precheck could not be reached.",
                    decision="UNKNOWN",
                    reason_codes=chunk,
                    reasons=list(chunk),
                    fail_closed_for_call=fail_closed_for_call,
                )
                if not fail_closed_for_call:
                    continue
                return
            status = _status_code(response)
            if not (200 <= status < 300):
                fail(
                    code="health_unavailable",
                    message=f"Valid8 batch precheck returned HTTP {status}.",
                    decision="UNKNOWN",
                    reason_codes=chunk,
                    reasons=list(chunk),
                    fail_closed_for_call=fail_closed_for_call,
                )
                if not fail_closed_for_call:
                    continue
                return
            body = _response_json(response)
            results = body.get("results") if isinstance(body, dict) else None
            if not isinstance(results, list):
                fail(
                    code="invalid_health_response",
                    message="Valid8 batch precheck returned an unexpected payload.",
                    decision="UNKNOWN",
                    reason_codes=chunk,
                    reasons=list(chunk),
                    fail_closed_for_call=fail_closed_for_call,
                )
                if not fail_closed_for_call:
                    continue
                return
            by_agent: Dict[str, Dict[str, Any]] = {}
            for item in results:
                if not isinstance(item, dict):
                    continue
                raw_id = item.get("agentId", item.get("agent_id"))
                try:
                    normalized = _normalize_agent_id(raw_id)
                except ValueError:
                    continue
                by_agent[normalized] = item
            for agent_id in chunk:
                record = by_agent.get(agent_id)
                if record is None:
                    unknown.append({"agentId": agent_id, "verdict": None, "status": None})
                    continue
                verdict_class = record.get("verdictClass")
                if verdict_class not in ("allow", "block", "unknown"):
                    verdict = str(record.get("verdict") or "").strip().lower()
                    verdict_class = "allow" if verdict == "go" else "block" if verdict == "avoid" else "unknown"
                entry = {
                    "agentId": agent_id,
                    "verdict": record.get("verdict"),
                    "status": record.get("status"),
                }
                if verdict_class == "block":
                    blocked.append(entry)
                elif verdict_class == "unknown":
                    unknown.append(entry)
        if blocked:
            fail(
                code="agent_blocked",
                message=(
                    f"Valid8 circuit breaker blocked {len(blocked)} agent(s): "
                    "pre-payment decision is BLOCK."
                ),
                decision="BLOCK",
                reason_codes=["agent_blocked"],
                reasons=[
                    f"Agent {item['agentId']} returned pre-payment decision {item.get('verdict') or 'BLOCK'}."
                    for item in blocked
                ],
                fail_closed_for_call=fail_closed_for_call,
            )
            if fail_closed_for_call:
                return
        if unknown:
            fail(
                code="health_unavailable",
                message=(
                    f"Valid8 circuit breaker could not confirm {len(unknown)} agent(s) before payment."
                ),
                decision="UNKNOWN",
                reason_codes=["health_unavailable"],
                reasons=[
                    f"Agent {item['agentId']} has no confirmed pre-payment decision."
                    for item in unknown
                ],
                fail_closed_for_call=fail_closed_for_call,
            )

    def guarded_fetch(url: str, **kwargs: Any) -> Any:
        fail_closed_for_call = bool(kwargs.pop("fail_closed", fail_closed))
        skip_health_check = bool(kwargs.pop("skip_health_check", False))
        request_agent_id = kwargs.pop("agent_id", None)
        request_agent_ids = kwargs.pop("agent_ids", None)
        try:
            assert_public_https_url(url)
        except SafeUrlError as exc:
            raise Valid8CircuitBreakerError(
                "The request URL was rejected.",
                code="health_unavailable",
                decision="UNKNOWN",
                reason_codes=["url_rejected"],
                reasons=[exc.code],
            ) from exc
        if skip_health_check:
            return call_target(url, kwargs)

        raw_batch_ids = request_agent_ids
        if raw_batch_ids is not None and batch:
            batch_ids = _normalize_agent_id_list(raw_batch_ids)
            if batch_ids is None:
                fail(
                    code="agent_unresolved",
                    message="Could not resolve valid Valid8 agent_ids for this request.",
                    decision="UNKNOWN",
                    reason_codes=["agent_unresolved"],
                    fail_closed_for_call=fail_closed_for_call,
                )
            else:
                run_batch(batch_ids, fail_closed_for_call)
            return call_target(url, kwargs)

        try:
            agent_id = (
                _normalize_agent_id(request_agent_id) if request_agent_id is not None else None
            )
        except ValueError:
            agent_id = None
        if agent_id is None:
            agent_id = _agent_id_from_url(url)
        if agent_id is None:
            fail(
                code="agent_unresolved",
                message="Could not resolve a Valid8 agent_id for this request.",
                decision="UNKNOWN",
                reason_codes=["agent_unresolved"],
                fail_closed_for_call=fail_closed_for_call,
            )
            return call_target(url, kwargs)

        snapshot, failure_reason = fetch_health(agent_id)
        if snapshot is None:
            decision = "BLOCK" if failure_reason == "agent_not_found" else "UNKNOWN"
            fail(
                code=failure_reason,
                message=f"Valid8 health check is unavailable for agent {agent_id}.",
                decision=decision,
                agent_id=agent_id,
                reason_codes=[failure_reason],
                reasons=[failure_reason],
                fail_closed_for_call=fail_closed_for_call,
            )
            return call_target(url, kwargs)

        guard = _decide_guard(
            agent_id=agent_id,
            snapshot=snapshot,
            failure_reason=failure_reason,
            allow_degraded=False,
            min_health_score=min_health_score,
            pay_to=None,
        )
        if not guard["allow"]:
            reason = str(guard.get("reason") or "agent_blocked")
            decision = "UNKNOWN" if reason in _UNKNOWN_REASONS else "BLOCK"
            fail(
                code=reason if decision == "UNKNOWN" else "agent_blocked",
                message=f"Valid8 circuit breaker blocked agent {agent_id}: {reason}.",
                decision=decision,
                agent_id=agent_id,
                status=snapshot.get("status"),
                reason_codes=[reason],
                reasons=[reason],
                fail_closed_for_call=fail_closed_for_call,
            )
        return call_target(url, kwargs)

    return guarded_fetch
