"""Offline precheck gate for the x402 ``precheck`` extension (Python parity port).

Mirrors the TypeScript ``precheck-gate`` module: same options, reasons, decision
fields and default clock behavior. Hooks never throw and perform no network I/O.
"""

from __future__ import annotations

import inspect
import math
import time
from typing import Any, Callable, Dict, List, Optional

from .receipt_first import (
    _is_number,
    policy_from_body,
    verify_receipt_first_v2,
    verify_receipt_first_v2_pre_settlement,
)

PRECHECK_EXTENSION_KEY = "precheck"

PRECHECK_GATE_REASONS = (
    "GATE_ERROR",
    "MISSING_RECEIPT",
    "MISSING_URL",
    "UNSUPPORTED_VERSION",
    "PERMIT2_UNSUPPORTED",
    "SPOOFED_PERMIT2",
)

GATE_ERROR_MESSAGE = "Precheck gate internal error"

_MISSING = object()


def _is_record(value: Any) -> bool:
    return isinstance(value, dict)


def _own(record: Any, key: str) -> Any:
    try:
        if not isinstance(record, dict) or key not in record:
            return _MISSING
        return record[key]
    except Exception:
        return _MISSING


def _own_or(record: Any, key: str, default: Any = None) -> Any:
    value = _own(record, key)
    return default if value is _MISSING else value


def _has_own(record: Any, key: str) -> bool:
    try:
        return isinstance(record, dict) and key in record
    except Exception:
        return False


def _read_string(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and len(value) > 0 else None


def _is_finite_integer(value: Any) -> bool:
    if not _is_number(value):
        return False
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer()
    return True


def _get(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name)
    except Exception:
        return None


def _settle(value: Any) -> Any:
    """Resolve an awaitable from a resolver when no event loop is running."""
    try:
        if inspect.isawaitable(value):
            import asyncio

            loop = asyncio.new_event_loop()
            try:
                return loop.run_until_complete(value)
            finally:
                loop.close()
        return value
    except Exception:
        raise


def get_precheck_extension(extensions: Any) -> Any:
    try:
        value = _own(extensions, PRECHECK_EXTENSION_KEY)
        return None if value is _MISSING else value
    except Exception:
        return None


def _extract_precheck_receipt_strict(extensions: Any) -> Any:
    precheck_value = _own(extensions, PRECHECK_EXTENSION_KEY)
    precheck = None if precheck_value is _MISSING else precheck_value
    if not isinstance(precheck, dict):
        return None
    info = _own(precheck, "info")
    if isinstance(info, dict):
        receipt = _own(info, "receipt")
        if receipt is not _MISSING and receipt is not None:
            return receipt
        return None
    receipt = _own(precheck, "receipt")
    if receipt is not _MISSING and receipt is not None:
        return receipt
    if _has_own(precheck, "version") or _has_own(precheck, "mode") or _has_own(precheck, "signature"):
        return precheck
    return None


def extract_precheck_receipt(extensions: Any) -> Any:
    try:
        return _extract_precheck_receipt_strict(extensions)
    except Exception:
        return None


def validate_extensions(payment_required: Any, payment_payload: Any) -> Dict[str, Any]:
    try:
        extensions = _own(payment_payload, "extensions")
        if not isinstance(extensions, dict) or not _has_own(extensions, PRECHECK_EXTENSION_KEY):
            return {"valid": True}
        receipt = _extract_precheck_receipt_strict(extensions)
        if receipt is None:
            return {
                "valid": False,
                "invalidReason": "missing_receipt",
                "extensionKey": PRECHECK_EXTENSION_KEY,
            }
        if not isinstance(receipt, dict):
            return {
                "valid": False,
                "invalidReason": "invalid_receipt",
                "extensionKey": PRECHECK_EXTENSION_KEY,
            }
        return {"valid": True}
    except Exception:
        return {
            "valid": False,
            "invalidReason": "invalid_receipt",
            "extensionKey": PRECHECK_EXTENSION_KEY,
        }


validate_precheck_extensions = validate_extensions
get_precheck_receipt = extract_precheck_receipt


_OPTION_KEYS = (
    ("mode", ("mode",)),
    ("jwks", ("jwks",)),
    ("policyObject", ("policyObject", "policy_object")),
    ("policy", ("policy",)),
    ("policyBody", ("policyBody", "policy_body")),
    ("resolvePolicy", ("resolvePolicy", "resolve_policy")),
    ("publicSuffixes", ("publicSuffixes", "public_suffixes")),
    ("acceptedKeys", ("acceptedKeys", "accepted_keys")),
    ("now", ("now",)),
    ("clock", ("clock",)),
    ("clockSkewSeconds", ("clockSkewSeconds", "clock_skew_seconds")),
    ("requestedUrl", ("requestedUrl", "requested_url")),
    ("getRequestedUrl", ("getRequestedUrl", "get_requested_url")),
    ("expectedUrl", ("expectedUrl", "expected_url")),
    ("onDecision", ("onDecision", "on_decision")),
)


def _snapshot_options(options: Any) -> Dict[str, Any]:
    values: Dict[str, Any] = {}
    error: Optional[str] = None
    if options is None:
        return {"values": values, "error": None}
    try:
        record_ok = isinstance(options, dict)
    except Exception:
        record_ok = False
    if not record_ok:
        # Accept plain attribute objects too, without trusting hostile getters.
        try:
            if isinstance(options, (str, bytes, int, float, bool, list, tuple, set)):
                return {"values": values, "error": "options must be an object"}
            record_ok = True
        except Exception:
            record_ok = False
    if not record_ok:
        return {"values": values, "error": "options must be an object"}
    for canonical, aliases in _OPTION_KEYS:
        try:
            if isinstance(options, dict):
                found = False
                for alias in aliases:
                    if alias in options:
                        values[canonical] = options[alias]
                        found = True
                        break
                if not found and canonical == "mode":
                    values[canonical] = _MISSING
            else:
                found = False
                for alias in aliases:
                    if hasattr(options, alias):
                        values[canonical] = getattr(options, alias)
                        found = True
                        break
                if not found:
                    values[canonical] = _MISSING
        except Exception:
            if error is None:
                error = "options could not be read"
    return {"values": values, "error": error}


def _option(values: Dict[str, Any], key: str) -> Any:
    value = values.get(key, _MISSING)
    return None if value is _MISSING else value


def _has_option(values: Dict[str, Any], key: str) -> bool:
    return key in values and values[key] is not _MISSING


def _config_error_for(options: Dict[str, Any]) -> Optional[str]:
    def val(key: str) -> Any:
        return options.get(key, _MISSING)

    mode = val("mode")
    if mode is not _MISSING and mode not in ("enforce", "shadow"):
        return "mode must be enforce or shadow"
    for key in ("now", "clock"):
        value = val(key)
        if value is not _MISSING and not callable(value):
            return key + " must be a function"
    skew = val("clockSkewSeconds")
    if skew is not _MISSING:
        if not _is_number(skew) or not math.isfinite(float(skew)) or skew < 0:
            return "clockSkewSeconds must be a non-negative finite number"
    for key in ("onDecision", "resolvePolicy"):
        value = val(key)
        if value is not _MISSING and not callable(value):
            return key + " must be a function"
    requested = val("requestedUrl")
    if (
        requested is not _MISSING
        and requested is not None
        and not isinstance(requested, str)
        and not callable(requested)
    ):
        return "requestedUrl must be a string, null or function"
    get_requested = val("getRequestedUrl")
    if get_requested is not _MISSING and not callable(get_requested):
        return "getRequestedUrl must be a function"
    expected = val("expectedUrl")
    if (
        expected is not _MISSING
        and not isinstance(expected, str)
        and not callable(expected)
    ):
        return "expectedUrl must be a string or function"
    accepted_keys = val("acceptedKeys")
    if accepted_keys is not _MISSING and accepted_keys is not None:
        if not isinstance(accepted_keys, (list, tuple)) or not all(
            isinstance(key, str) for key in accepted_keys
        ):
            return "acceptedKeys must be an array of strings or null"
    suffixes = val("publicSuffixes")
    if suffixes is not _MISSING and suffixes is not None:
        if not isinstance(suffixes, (list, tuple)) or not all(
            isinstance(item, str) for item in suffixes
        ):
            return "publicSuffixes must be an array of strings or null"
    jwks = val("jwks")
    if (
        jwks is not _MISSING
        and jwks is not None
        and not callable(jwks)
        and not isinstance(jwks, dict)
    ):
        return "jwks must be an object, null or function"
    return None


def _read_url_from_record(record: Any) -> Optional[str]:
    if isinstance(record, str):
        return _read_string(record)
    if not isinstance(record, dict):
        return None
    direct = _read_string(_own_or(record, "url"))
    if direct:
        return direct
    resource = _own_or(record, "resource")
    if isinstance(resource, str):
        return _read_string(resource)
    if isinstance(resource, dict):
        nested = _read_string(_own_or(resource, "url"))
        if nested:
            return nested
    request = _own_or(record, "request")
    if isinstance(request, dict):
        nested = _read_string(_own_or(request, "url"))
        if nested:
            return nested
    return None


def _read_context_url(context: Any) -> Optional[str]:
    if not isinstance(context, dict):
        return None
    direct = _read_string(_own_or(context, "requestedUrl")) or _read_string(_own_or(context, "url"))
    if direct:
        return direct
    candidates = [
        _own_or(context, "resource"),
        _own_or(context, "paymentRequired"),
        _own_or(context, "paymentRequiredResponse"),
        _own_or(context, "transportContext"),
    ]
    for candidate in candidates:
        url = _read_url_from_record(candidate)
        if url:
            return url
        if isinstance(candidate, dict):
            response = _own_or(candidate, "response")
            response_url = _read_url_from_record(response)
            if response_url:
                return response_url
            nested_resource = _own_or(candidate, "resource")
            nested_url = _read_url_from_record(nested_resource)
            if nested_url:
                return nested_url
    return None


def _read_requirements_url(requirements: Any) -> Optional[str]:
    if not isinstance(requirements, dict):
        return None
    resource = _own_or(requirements, "resource")
    return (
        _read_string(resource)
        or _read_string(_own_or(requirements, "resourceUrl"))
        or _read_string(_own_or(requirements, "url"))
        or _read_url_from_record(resource)
    )


def _read_payload_url(payment_payload: Any) -> Optional[str]:
    if not isinstance(payment_payload, dict):
        return None
    resource = _own_or(payment_payload, "resource")
    if isinstance(resource, str):
        return _read_string(resource)
    if isinstance(resource, dict):
        return _read_string(_own_or(resource, "url"))
    return None


def _has_permit2_marker(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    for key in ("assetTransferMethod", "paymentFlow", "scheme"):
        value = _own_or(record, key)
        if isinstance(value, str) and value.lower() == "permit2":
            return True
    return False


def _make_decision(
    mode: str, code: str, extras: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    extras = extras or {}
    verifier = extras.get("verifier")
    passed = code == "BOUND"
    allowed = True if mode == "shadow" else passed
    decision: Dict[str, Any] = {
        "mode": mode,
        "allowed": allowed,
        "blocked": mode == "enforce" and not passed,
        "code": code,
        "reason": code,
        "issuer": extras.get("issuer"),
        "keyThumbprint": extras.get("keyThumbprint"),
        "verifier": verifier,
    }
    if extras.get("hook"):
        decision["hook"] = extras["hook"]
    if "phase" in extras and extras["phase"] is not _MISSING:
        decision["phase"] = extras["phase"]
    if extras.get("error"):
        decision["error"] = extras["error"]
    return decision


def _extract_context(
    context: Any, options: Dict[str, Any]
) -> Dict[str, Any]:
    root = context if isinstance(context, dict) else {}
    payment_payload = _own_or(root, "paymentPayload", _MISSING)
    if not isinstance(payment_payload, dict):
        legacy = _own_or(root, "payload", _MISSING)
        if isinstance(legacy, dict):
            if (
                _has_own(legacy, "payload")
                or _has_own(legacy, "accepted")
                or _has_own(legacy, "extensions")
                or _has_own(legacy, "x402Version")
                or _has_own(legacy, "resource")
            ):
                payment_payload = legacy
            elif _has_own(legacy, "authorization"):
                payment_payload = {
                    "payload": legacy,
                    "accepted": _own_or(root, "requirements"),
                }
    if not isinstance(payment_payload, dict):
        payment_payload = {}
    payload_record = payment_payload

    requirements = _own_or(root, "requirements", _MISSING)
    if not isinstance(requirements, dict):
        requirements = _own_or(root, "paymentRequirements", _MISSING)
    if not isinstance(requirements, dict):
        requirements = {}

    version = _own(payload_record, "x402Version")
    if version is not _MISSING and version is not None:
        try:
            if version != 2:
                return {"ok": False, "code": "UNSUPPORTED_VERSION"}
        except Exception:
            return {"ok": False, "code": "UNSUPPORTED_VERSION"}
    elif version is None:
        # Present null is not undefined; the TypeScript gate rejects it.
        if _has_own(payload_record, "x402Version"):
            return {"ok": False, "code": "UNSUPPORTED_VERSION"}

    accepted = _own_or(payload_record, "accepted", _MISSING)
    if not isinstance(accepted, dict):
        accepts = _own_or(requirements, "accepts")
        if isinstance(accepts, list) and accepts and isinstance(accepts[0], dict):
            accepted = accepts[0]
        else:
            accepted = requirements

    inner = _own_or(payload_record, "payload")
    inner_record = inner if isinstance(inner, dict) else {}
    authorization = _own(inner_record, "authorization")
    if authorization is _MISSING:
        authorization = _own(payload_record, "authorization")
    if authorization is _MISSING:
        authorization = {}

    if (
        _has_permit2_marker(requirements)
        or _has_permit2_marker(_own_or(requirements, "extra"))
        or _has_permit2_marker(accepted)
        or _has_permit2_marker(_own_or(accepted, "extra"))
    ):
        return {"ok": False, "code": "PERMIT2_UNSUPPORTED"}
    if (
        _has_own(inner_record, "permit2Authorization")
        or _has_own(payload_record, "permit2Authorization")
        or _has_own(root, "permit2Authorization")
    ):
        return {"ok": False, "code": "SPOOFED_PERMIT2"}

    extensions = _own_or(payload_record, "extensions", _MISSING)
    if not isinstance(extensions, dict):
        extensions = _own_or(root, "extensions", _MISSING)
    receipt = _extract_precheck_receipt_strict(extensions)
    if receipt is None:
        return {"ok": False, "code": "MISSING_RECEIPT"}

    payload_url = _read_payload_url(payload_record)
    authoritative: Optional[str] = None
    requested_option = _option(options, "requestedUrl")
    if callable(requested_option):
        authoritative = _read_string(_settle(requested_option(context)))
    elif isinstance(requested_option, str):
        authoritative = _read_string(requested_option)
    get_requested = _option(options, "getRequestedUrl")
    if not authoritative and callable(get_requested):
        authoritative = _read_string(_settle(get_requested(context)))
    expected = _option(options, "expectedUrl")
    if not authoritative and expected is not None:
        authoritative = (
            _read_string(_settle(expected(context))) if callable(expected) else _read_string(expected)
        )
    if not authoritative:
        authoritative = _read_context_url(root)
    if not authoritative:
        authoritative = _read_requirements_url(requirements)

    requested_url: Optional[str] = None
    if authoritative:
        if payload_url and payload_url != authoritative:
            return {"ok": False, "code": "RESOURCE_MISMATCH"}
        requested_url = authoritative
    elif payload_url:
        requested_url = payload_url
    if not requested_url:
        return {"ok": False, "code": "MISSING_URL"}

    phase_value = _own_or(root, "phase")
    phase = phase_value if isinstance(phase_value, str) else None
    return {
        "ok": True,
        "value": {
            "receipt": receipt,
            "accepted": accepted,
            "authorization": authorization,
            "paymentPayload": payment_payload,
            "requirements": requirements,
            "requestedUrl": requested_url,
            "phase": phase,
        },
    }


class PrecheckGate:
    def __init__(self, options: Any = None) -> None:
        snapshot = _snapshot_options(options)
        self._options: Dict[str, Any] = snapshot.get("values", {})
        config_error = snapshot.get("error")
        if config_error is None:
            try:
                config_error = _config_error_for(self._options)
            except Exception:
                config_error = "options could not be read"
        self._config_error = config_error
        mode_value = self._options.get("mode", _MISSING)
        self.mode = "shadow" if mode_value == "shadow" else "enforce"
        skew = self._options.get("clockSkewSeconds", _MISSING)
        if (
            _is_number(skew)
            and math.isfinite(float(skew))
            and skew >= 0
        ):
            self._clock_skew = float(skew)
        else:
            self._clock_skew = 0.0

    def _notify(self, decision: Dict[str, Any]) -> None:
        try:
            callback = _option(self._options, "onDecision")
            if callable(callback):
                _settle(callback(decision))
        except Exception:
            pass

    def _evaluate(self, context: Any, hook_name: Optional[str] = None) -> Dict[str, Any]:
        fallback_phase: Optional[str] = None
        try:
            if self._config_error:
                decision = _make_decision(
                    self.mode,
                    "GATE_ERROR",
                    {"hook": hook_name, "error": "Invalid configuration: " + self._config_error},
                )
                self._notify(decision)
                return decision
            context_record = context if isinstance(context, dict) else {}
            phase_value = _own_or(context_record, "phase")
            fallback_phase = phase_value if isinstance(phase_value, str) else None
            extracted = _extract_context(context_record, self._options)
            if not extracted.get("ok"):
                decision = _make_decision(
                    self.mode,
                    extracted["code"],
                    {"hook": hook_name, "phase": fallback_phase},
                )
                self._notify(decision)
                return decision
            facts = extracted["value"]

            now_fn = _option(self._options, "now")
            if not callable(now_fn):
                now_fn = _option(self._options, "clock")
            if not callable(now_fn):
                now_fn = lambda: math.floor(time.time())
            now = _settle(now_fn())
            now_nan = isinstance(now, float) and math.isnan(now)
            now_inf = isinstance(now, float) and math.isinf(now)
            if not _is_number(now) or now_nan or (not now_inf and now < 0):
                decision = _make_decision(
                    self.mode,
                    "GATE_ERROR",
                    {"hook": hook_name, "phase": facts.get("phase"), "error": "Invalid clock value"},
                )
                self._notify(decision)
                return decision

            pre_settlement_clock = not math.isfinite(float(now))
            settled_at = now
            receipt = facts.get("receipt")
            if not pre_settlement_clock and isinstance(receipt, dict):
                checked_at = _own_or(receipt, "checkedAt")
                expiry = _own_or(receipt, "expiry")
                if (
                    _is_finite_integer(checked_at)
                    and _is_finite_integer(expiry)
                    and now < checked_at
                    and checked_at - now <= self._clock_skew
                ):
                    settled_at = checked_at

            policy_object: Any = _MISSING
            policy_resolver_failed = False
            if _has_option(self._options, "policyBody") and isinstance(
                self._options["policyBody"], str
            ):
                policy_object = policy_from_body(self._options["policyBody"])
            elif _has_option(self._options, "policyObject"):
                policy_object = self._options["policyObject"]
            elif _has_option(self._options, "policy"):
                policy_object = self._options["policy"]
            elif callable(_option(self._options, "resolvePolicy")):
                try:
                    resolver = self._options["resolvePolicy"]
                    policy_object = _settle(resolver(context_record))
                except Exception:
                    policy_resolver_failed = True
                    policy_object = None
            else:
                policy_object = None
            if policy_resolver_failed:
                decision = _make_decision(
                    self.mode,
                    "POLICY_UNAVAILABLE",
                    {"hook": hook_name, "phase": facts.get("phase")},
                )
                self._notify(decision)
                return decision
            if callable(policy_object):
                policy_object = _settle(policy_object(context_record))

            if _has_option(self._options, "jwks"):
                jwks = self._options["jwks"]
            else:
                jwks = None
            if callable(jwks):
                receipt_record = receipt if isinstance(receipt, dict) else {}
                issuer = _read_string(_own_or(receipt_record, "issuer"))
                jwks = _settle(jwks(issuer, context_record))

            accepted_keys: Any = _MISSING
            if _has_option(self._options, "acceptedKeys"):
                raw_keys = self._options["acceptedKeys"]
                accepted_keys = None if raw_keys is None else raw_keys

            suffixes = _option(self._options, "publicSuffixes")
            suffixes_value = [item for item in suffixes] if isinstance(suffixes, (list, tuple)) else []
            verify_input: Dict[str, Any] = {
                "receipt": receipt,
                "accepted": facts.get("accepted"),
                "authorization": facts.get("authorization"),
                "requestedUrl": facts.get("requestedUrl"),
                "jwks": jwks if jwks is not None else None,
                "policyObject": None if policy_object is _MISSING else policy_object,
                "publicSuffixes": suffixes_value,
            }
            if accepted_keys is not _MISSING:
                verify_input["acceptedKeys"] = accepted_keys
            if pre_settlement_clock:
                verify_input["now"] = now
                verifier = verify_receipt_first_v2_pre_settlement(verify_input)
            else:
                verify_input["settledAt"] = settled_at
                verifier = verify_receipt_first_v2(verify_input)
            decision = _make_decision(
                self.mode,
                verifier.get("result", "MISSING_FIELD"),
                {
                    "hook": hook_name,
                    "phase": facts.get("phase"),
                    "issuer": verifier.get("issuer"),
                    "keyThumbprint": verifier.get("keyThumbprint"),
                    "verifier": verifier,
                },
            )
            self._notify(decision)
            return decision
        except Exception as error:
            message = str(error) or GATE_ERROR_MESSAGE
            decision = _make_decision(
                self.mode,
                "GATE_ERROR",
                {"hook": hook_name, "phase": fallback_phase, "error": message},
            )
            self._notify(decision)
            return decision

    def check(self, context: Any) -> Dict[str, Any]:
        return self._evaluate(context)

    def _run_hook(self, hook_name: str, context: Any) -> Optional[Dict[str, Any]]:
        try:
            decision = self._evaluate(context, hook_name)
        except Exception as error:
            message = str(error) or GATE_ERROR_MESSAGE
            decision = _make_decision(
                self.mode,
                "GATE_ERROR",
                {"hook": hook_name, "error": message},
            )
            self._notify(decision)
        if decision.get("blocked"):
            return {
                "abort": True,
                "reason": decision.get("code"),
                "message": "Valid8 precheck gate blocked the payment: " + str(decision.get("code")),
            }
        return None

    def on_before_verify(self, context: Any) -> Optional[Dict[str, Any]]:
        return self._run_hook("onBeforeVerify", context)

    def on_before_settle(self, context: Any) -> Optional[Dict[str, Any]]:
        return self._run_hook("onBeforeSettle", context)

    # camelCase aliases matching the TypeScript gate object
    onBeforeVerify = on_before_verify
    onBeforeSettle = on_before_settle
    check_direct = check


def create_precheck_gate(options: Any = None) -> PrecheckGate:
    try:
        return PrecheckGate(options)
    except Exception:
        gate = PrecheckGate(None)
        gate._config_error = "options could not be read"
        return gate


def attach_precheck_gate(server: Any, options: Any = None) -> Any:
    gate = create_precheck_gate(options)
    try:
        verify_hook = _get(server, "onBeforeVerify") or _get(server, "on_before_verify")
        if callable(verify_hook):
            verify_hook(gate.onBeforeVerify)
    except Exception:
        pass
    try:
        settle_hook = _get(server, "onBeforeSettle") or _get(server, "on_before_settle")
        if callable(settle_hook):
            settle_hook(gate.onBeforeSettle)
    except Exception:
        pass
    try:
        setattr(server, "precheckGate", gate)
    except Exception:
        pass
    return server


def attach_precheck_facilitator(facilitator: Any, options: Any = None) -> Any:
    try:
        register = _get(facilitator, "registerExtension") or _get(
            facilitator, "register_extension"
        )
        if callable(register):
            register({"key": PRECHECK_EXTENSION_KEY})
    except Exception:
        pass
    return attach_precheck_gate(facilitator, options)
