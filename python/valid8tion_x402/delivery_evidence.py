"""Signed delivery evidence (valid8.delivery-evidence.v1), Python parity port.

Evidence records what its signer states about delivery. It is separate from the
Mode 1 receipt-first ``precheck`` receipt and from ``Valid8tionDeliveryReceipt``.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import re
from typing import Any, Callable, Dict, Optional

from .receipt_first import (
    JcsCanonicalizationError,
    _b64url_decode,
    _b64url_encode,
    _host_of_url,
    _is_https_origin,
    _is_number,
    canonicalize_jcs,
    compute_policy_version,
    compute_receipt_digest,
    compute_terms_hash,
    fetch_precheck_jwks,
    public_suffix_owner,
    rfc7638_thumbprint,
)

try:  # pragma: no cover - dependency
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except Exception:  # pragma: no cover
    Ed25519PublicKey = None  # type: ignore

DELIVERY_EVIDENCE_SCHEMA = "valid8.delivery-evidence.v1"
DELIVERY_EVIDENCE_OUTCOMES = ("delivered", "not_delivered", "partial")
DELIVERY_EVIDENCE_CODES = (
    "BOUND",
    "MISSING_FIELD",
    "WRONG_SCHEMA",
    "NOT_CANONICAL",
    "DIGEST_MISMATCH",
    "ISSUER_NOT_ORIGIN",
    "MISSING_ALGORITHM",
    "WRONG_ALGORITHM",
    "KEY_NOT_PUBLISHED",
    "BAD_SIGNATURE",
    "SIGNING_FAILED",
    "RECEIPT_MISMATCH",
    "TERMS_MISMATCH",
    "OUTSIDE_VALIDITY",
    "ISSUER_NOT_ALLOWED",
    "ISSUER_IS_SELLER",
)

DELIVERY_REPORT_SCHEMA = "valid8.delivery-report.v1"
_MISSING = object()


def _is_record(value: Any) -> bool:
    return isinstance(value, dict)


def _own(record: Any, key: str, default: Any = None) -> Any:
    try:
        if not isinstance(record, dict) or key not in record:
            return default
        return record[key]
    except Exception:
        return default


def _has_own(record: Any, key: str) -> bool:
    try:
        return isinstance(record, dict) and key in record
    except Exception:
        return False


def _absent(value: Any) -> bool:
    return value is None or value == ""


def _finite_whole(value: Any) -> bool:
    if not _is_number(value):
        return False
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return False
        return abs(value) < 2 ** 53
    return abs(value) < 2 ** 53


def _is_outcome(value: Any) -> bool:
    return isinstance(value, str) and value in DELIVERY_EVIDENCE_OUTCOMES


def _make_result(result: str, issuer: Optional[str], key_thumbprint: Optional[str]) -> Dict[str, Any]:
    bound = result == "BOUND"
    return {
        "result": result,
        "code": result,
        "ok": bound,
        "valid": bound,
        "issuer": issuer,
        "keyThumbprint": key_thumbprint,
    }


def _unsigned(evidence: Any) -> Dict[str, Any]:
    return {
        key: value
        for key, value in evidence.items()
        if key not in ("signature", "evidenceDigest")
    }


def compute_delivery_evidence_digest(evidence: Any) -> str:
    if not isinstance(evidence, dict):
        raise JcsCanonicalizationError("A delivery evidence object is required.")
    return "0x" + hashlib.sha256(
        canonicalize_jcs(_unsigned(evidence)).encode("utf-8")
    ).hexdigest()


def _normalize_signature(value: Any) -> Optional[str]:
    if isinstance(value, str):
        lower = value.lower()
        return lower if re.fullmatch(r"0x[0-9a-f]{128}", lower) else None
    if isinstance(value, (bytes, bytearray)):
        try:
            return "0x" + bytes(value).hex()
        except Exception:
            return None
    if isinstance(value, list):
        try:
            return "0x" + bytes(value).hex()
        except Exception:
            return None
    if isinstance(value, dict) and isinstance(value.get("signature"), str):
        return _normalize_signature(value["signature"])
    return None


def _validate_fields(fields: Any) -> Dict[str, Any]:
    if not isinstance(fields, dict):
        return {"ok": False, "code": "MISSING_FIELD"}
    if "schema" in fields and fields.get("schema") is not None and fields.get("schema") != DELIVERY_EVIDENCE_SCHEMA:
        return {"ok": False, "code": "WRONG_SCHEMA"}
    required = (
        "issuer",
        "receiptDigest",
        "termsHash",
        "outcome",
        "deliveredAt",
        "checkedAt",
        "expiry",
        "keyId",
    )
    for key in required:
        if key not in fields or _absent(fields.get(key)):
            return {"ok": False, "code": "MISSING_FIELD"}
    if not _is_https_origin(fields.get("issuer")):
        return {"ok": False, "code": "ISSUER_NOT_ORIGIN"}
    if not isinstance(fields.get("receiptDigest"), str) or not re.fullmatch(
        r"0x[0-9a-f]{64}", fields.get("receiptDigest")
    ):
        return {"ok": False, "code": "MISSING_FIELD"}
    if not isinstance(fields.get("termsHash"), str) or not re.fullmatch(
        r"0x[0-9a-f]{64}", fields.get("termsHash")
    ):
        return {"ok": False, "code": "MISSING_FIELD"}
    if not _is_outcome(fields.get("outcome")):
        return {"ok": False, "code": "MISSING_FIELD"}
    if not isinstance(fields.get("keyId"), str):
        return {"ok": False, "code": "MISSING_FIELD"}
    commerce_payment_id = fields.get("commercePaymentId")
    if commerce_payment_id is not None:
        if (
            not isinstance(commerce_payment_id, str)
            or len(commerce_payment_id) < 8
            or len(commerce_payment_id) > 160
            or not re.fullmatch(r"[A-Za-z0-9_.:-]+", commerce_payment_id)
        ):
            return {"ok": False, "code": "MISSING_FIELD"}
    if (
        not _finite_whole(fields.get("deliveredAt"))
        or not _finite_whole(fields.get("checkedAt"))
        or not _finite_whole(fields.get("expiry"))
    ):
        return {"ok": False, "code": "MISSING_FIELD"}
    checked_at = fields.get("checkedAt")
    delivered_at = fields.get("deliveredAt")
    expiry = fields.get("expiry")
    if not (checked_at <= expiry) or delivered_at < checked_at or delivered_at > expiry:
        return {"ok": False, "code": "OUTSIDE_VALIDITY"}
    alg = fields.get("alg")
    if alg is not None and alg != "" and alg != "Ed25519":
        return {"ok": False, "code": "WRONG_ALGORITHM"}
    unsigned: Dict[str, Any] = {}
    for key in fields.keys():
        if key in ("signature", "evidenceDigest"):
            continue
        try:
            unsigned[key] = fields[key]
        except Exception:
            return {"ok": False, "code": "MISSING_FIELD"}
    unsigned["schema"] = DELIVERY_EVIDENCE_SCHEMA
    unsigned["alg"] = "Ed25519"
    try:
        canonicalize_jcs(unsigned)
    except Exception:
        return {"ok": False, "code": "NOT_CANONICAL"}
    return {"ok": True, "unsigned": unsigned}


def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        import asyncio

        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(value)
        finally:
            loop.close()
    return value


def create_delivery_evidence(fields: Any, options: Any) -> Dict[str, Any]:
    try:
        validated = _validate_fields(fields)
        if not validated.get("ok"):
            return {"ok": False, "code": validated.get("code")}
        unsigned = validated["unsigned"]
        digest = "0x" + hashlib.sha256(canonicalize_jcs(unsigned).encode("utf-8")).hexdigest()
        try:
            signer = options.get("sign") if isinstance(options, dict) else None
        except Exception:
            signer = None
        if not callable(signer):
            return {"ok": False, "code": "SIGNING_FAILED"}
        try:
            signed = _maybe_await(signer(digest, dict(unsigned)))
            signature = _normalize_signature(signed)
        except Exception:
            return {"ok": False, "code": "SIGNING_FAILED"}
        if signature is None:
            return {"ok": False, "code": "BAD_SIGNATURE"}
        evidence = dict(unsigned)
        evidence["schema"] = DELIVERY_EVIDENCE_SCHEMA
        evidence["alg"] = "Ed25519"
        evidence["evidenceDigest"] = digest
        evidence["signature"] = signature
        return {"ok": True, "evidence": evidence, "evidenceDigest": digest}
    except Exception:
        return {"ok": False, "code": "MISSING_FIELD"}


def _find_signing_key(jwks: Any, kid: Any) -> Optional[Dict[str, Any]]:
    try:
        if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
            return None
        if not isinstance(kid, str):
            return None
        matches = [
            candidate
            for candidate in jwks["keys"]
            if isinstance(candidate, dict) and candidate.get("kid") == kid
        ]
        if len(matches) != 1:
            return None
        jwk = matches[0]
        if (
            jwk.get("kty") != "OKP"
            or jwk.get("crv") != "Ed25519"
            or not isinstance(jwk.get("x"), str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", jwk["x"])
        ):
            return None
        raw = _b64url_decode(jwk["x"])
        if raw is None or len(raw) != 32 or _b64url_encode(raw) != jwk["x"]:
            return {"raw": None, "thumbprint": None}
        return {"raw": raw, "thumbprint": rfc7638_thumbprint(jwk)}
    except Exception:
        return None


def _verify_ed25519_raw(public_raw: Optional[bytes], message: bytes, signature: bytes) -> bool:
    try:
        if public_raw is None or len(public_raw) != 32 or len(signature) != 64:
            return False
        if Ed25519PublicKey is None:
            return False
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, message)
        return True
    except Exception:
        return False


def verify_delivery_evidence(input_obj: Any) -> Dict[str, Any]:
    issuer: Optional[str] = None
    try:
        if not isinstance(input_obj, dict):
            return _make_result("MISSING_FIELD", None, None)
        evidence_raw = input_obj.get("evidence")
        if isinstance(evidence_raw, dict) and isinstance(evidence_raw.get("issuer"), str):
            issuer = evidence_raw.get("issuer")
        for key in ("evidence", "receipt", "accepted", "jwks"):
            if key not in input_obj or input_obj.get(key) is _MISSING:
                return _make_result("MISSING_FIELD", issuer, None)
        if not isinstance(evidence_raw, dict):
            return _make_result("MISSING_FIELD", issuer, None)
        evidence = evidence_raw
        receipt_raw = input_obj.get("receipt")
        accepted_raw = input_obj.get("accepted")
        if not isinstance(receipt_raw, dict) or not isinstance(accepted_raw, dict):
            return _make_result("MISSING_FIELD", issuer, None)

        if _own(evidence, "schema", _MISSING) != DELIVERY_EVIDENCE_SCHEMA:
            return _make_result("WRONG_SCHEMA", issuer, None)
        required = (
            "issuer",
            "receiptDigest",
            "termsHash",
            "outcome",
            "deliveredAt",
            "checkedAt",
            "expiry",
            "keyId",
            "signature",
            "evidenceDigest",
        )
        for key in required:
            if key not in evidence or _absent(evidence.get(key)):
                return _make_result("MISSING_FIELD", issuer, None)
        if (
            not _finite_whole(evidence.get("deliveredAt"))
            or not _finite_whole(evidence.get("checkedAt"))
            or not _finite_whole(evidence.get("expiry"))
        ):
            return _make_result("MISSING_FIELD", issuer, None)
        if not _is_outcome(evidence.get("outcome")):
            return _make_result("MISSING_FIELD", issuer, None)

        try:
            computed = "0x" + hashlib.sha256(
                canonicalize_jcs(_unsigned(evidence)).encode("utf-8")
            ).hexdigest()
        except Exception:
            return _make_result("NOT_CANONICAL", issuer, None)
        if evidence.get("evidenceDigest") != computed:
            return _make_result("DIGEST_MISMATCH", issuer, None)
        if not _is_https_origin(evidence.get("issuer")):
            return _make_result("ISSUER_NOT_ORIGIN", issuer, None)
        if _absent(evidence.get("alg")):
            return _make_result("MISSING_ALGORITHM", issuer, None)
        if evidence.get("alg") != "Ed25519":
            return _make_result("WRONG_ALGORITHM", issuer, None)
        key = _find_signing_key(input_obj.get("jwks"), evidence.get("keyId"))
        if key is None:
            return _make_result("KEY_NOT_PUBLISHED", issuer, None)
        raw_sig = evidence.get("signature")
        if (
            not isinstance(raw_sig, str)
            or not re.fullmatch(r"0x[0-9a-f]{128}", raw_sig)
            or not _verify_ed25519_raw(
                key.get("raw"),
                bytes.fromhex(computed[2:]),
                bytes.fromhex(raw_sig[2:]),
            )
        ):
            return _make_result("BAD_SIGNATURE", issuer, key.get("thumbprint"))

        try:
            receipt_digest = compute_receipt_digest(receipt_raw)
            terms_hash = compute_terms_hash(accepted_raw)
        except Exception:
            return _make_result("NOT_CANONICAL", issuer, key.get("thumbprint"))
        if evidence.get("receiptDigest") != receipt_digest:
            return _make_result("RECEIPT_MISMATCH", issuer, key.get("thumbprint"))
        if evidence.get("termsHash") != terms_hash:
            return _make_result("TERMS_MISMATCH", issuer, key.get("thumbprint"))
        accepted_commerce = accepted_raw.get("commercePaymentId")
        if accepted_commerce is not None:
            if (
                not isinstance(accepted_commerce, str)
                or len(accepted_commerce) < 8
                or len(accepted_commerce) > 160
                or not re.fullmatch(r"[A-Za-z0-9_.:-]+", accepted_commerce)
            ):
                return _make_result("MISSING_FIELD", issuer, key.get("thumbprint"))
            if evidence.get("commercePaymentId") != accepted_commerce:
                return _make_result("RECEIPT_MISMATCH", issuer, key.get("thumbprint"))

        issuer_host = _host_of_url(evidence.get("issuer"))
        resource_host = _host_of_url(receipt_raw.get("resource"))
        if (
            issuer_host
            and resource_host
            and public_suffix_owner(issuer_host, ()) == public_suffix_owner(resource_host, ())
        ):
            return _make_result("ISSUER_IS_SELLER", issuer, key.get("thumbprint"))

        checked_at = evidence.get("checkedAt")
        delivered_at = evidence.get("deliveredAt")
        expiry = evidence.get("expiry")
        if not (checked_at <= expiry) or delivered_at < checked_at or delivered_at > expiry:
            return _make_result("OUTSIDE_VALIDITY", issuer, key.get("thumbprint"))

        if "acceptedKeys" in input_obj and input_obj.get("acceptedKeys") is not None:
            accepted_keys = input_obj.get("acceptedKeys")
            if not isinstance(accepted_keys, list):
                return _make_result("ISSUER_NOT_ALLOWED", issuer, key.get("thumbprint"))
            thumbprint = key.get("thumbprint")
            listed = thumbprint is not None and any(
                isinstance(item, str) and item == thumbprint for item in accepted_keys
            )
            if not listed:
                return _make_result("ISSUER_NOT_ALLOWED", issuer, key.get("thumbprint"))
        return _make_result("BOUND", issuer, key.get("thumbprint"))
    except Exception:
        return _make_result("MISSING_FIELD", issuer, None)


def build_delivery_report_message(evidence: Any) -> str:
    message = {"schema": DELIVERY_REPORT_SCHEMA, "evidence": evidence}
    try:
        return canonicalize_jcs(message)
    except Exception:
        try:
            return json.dumps(message)
        except Exception:
            return '{"schema":"' + DELIVERY_REPORT_SCHEMA + '","evidence":null}'


def _remote_post(
    fetch: Optional[Callable[..., Any]], url: str, body: str, timeout_ms: int
) -> Optional[tuple]:
    try:
        if fetch is None:
            import httpx  # type: ignore

            try:
                response = httpx.post(
                    url,
                    content=body.encode("utf-8"),
                    headers={"content-type": "application/json", "accept": "application/json"},
                    timeout=timeout_ms / 1000.0,
                    follow_redirects=False,
                )
            except Exception:
                return None
            return getattr(response, "status_code", None), getattr(response, "text", None)
        try:
            result = fetch(url, timeout_ms, body)
        except TypeError:
            try:
                result = fetch(url, body)
            except TypeError:
                result = fetch(url)
        if isinstance(result, (tuple, list)) and len(result) == 2:
            return result[0], result[1]
        if isinstance(result, dict):
            return result.get("status", result.get("status_code")), result.get("text", result.get("body"))
        return getattr(result, "status_code", getattr(result, "status", None)), getattr(
            result, "text", getattr(result, "body", None)
        )
    except Exception:
        return None


def request_delivery_evidence(endpoint_or_options: Any, maybe_options: Any = None) -> Dict[str, Any]:
    try:
        if isinstance(endpoint_or_options, str):
            options = dict(maybe_options or {})
            options["endpoint"] = endpoint_or_options
        elif isinstance(endpoint_or_options, dict):
            options = endpoint_or_options
        else:
            options = {}
        endpoint = options.get("endpoint") or options.get("url") or ""
        if not isinstance(endpoint, str) or not endpoint:
            return {
                "ok": False,
                "status": 0,
                "body": None,
                "code": "MISSING_FIELD",
                "error": "endpoint is required",
            }
        message = options.get("message")
        if not isinstance(message, str):
            message = build_delivery_report_message(options.get("evidence"))
        timeout = options.get("timeoutMs")
        if not _is_number(timeout) or not math.isfinite(float(timeout)) or timeout <= 0:
            timeout = 5000
        timeout_ms = min(30000, max(50, int(timeout)))
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            return {
                "ok": False,
                "status": 0,
                "body": None,
                "code": "DELIVERY_REPORT_FAILED",
                "error": "url_scheme_not_allowed",
            }
        fetch = options.get("fetch")
        result = _remote_post(fetch if callable(fetch) else None, endpoint, message, timeout_ms)
        if result is None:
            return {
                "ok": False,
                "status": 0,
                "body": None,
                "code": "DELIVERY_REPORT_FAILED",
                "error": "delivery report failed",
            }
        status, text = result
        if not isinstance(status, int):
            status = 0
        parsed: Any = text
        if isinstance(text, str):
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = text
        ok = 200 <= status < 300
        if ok:
            return {"ok": True, "status": status, "body": parsed}
        return {
            "ok": False,
            "status": status,
            "body": parsed,
            "code": "DELIVERY_REPORT_FAILED",
        }
    except Exception as error:
        return {
            "ok": False,
            "status": 0,
            "body": None,
            "code": "DELIVERY_REPORT_FAILED",
            "error": str(error) or "delivery report failed",
        }


def verify_delivery_evidence_remote(
    input_obj: Any,
    fetch: Optional[Callable[..., Any]] = None,
    timeout_ms: int = 3000,
) -> Dict[str, Any]:
    issuer: Optional[str] = None
    try:
        if not isinstance(input_obj, dict):
            return {**_make_result("MISSING_FIELD", None, None), "jwks": None}
        evidence_raw = input_obj.get("evidence")
        if isinstance(evidence_raw, dict) and isinstance(evidence_raw.get("issuer"), str):
            issuer = evidence_raw.get("issuer")
        if _has_own(input_obj, "jwks") and input_obj.get("jwks") is not None:
            jwks = input_obj.get("jwks")
        elif _is_https_origin(issuer):
            fetch_impl = input_obj.get("fetch") if callable(input_obj.get("fetch")) else fetch
            timeout = input_obj.get("timeoutMs", timeout_ms)
            if not _is_number(timeout) or not math.isfinite(float(timeout)):
                timeout = timeout_ms
            jwks = fetch_precheck_jwks(issuer, fetch_impl, int(timeout))
        else:
            jwks = None
        verify_input: Dict[str, Any] = {
            "evidence": evidence_raw,
            "receipt": input_obj.get("receipt"),
            "accepted": input_obj.get("accepted"),
            "jwks": jwks,
        }
        if "acceptedKeys" in input_obj:
            verify_input["acceptedKeys"] = input_obj.get("acceptedKeys")
        result = verify_delivery_evidence(verify_input)
        return {**result, "jwks": jwks}
    except Exception:
        return {**_make_result("MISSING_FIELD", issuer, None), "jwks": None}
