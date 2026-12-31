"""Unsigned call plan guard for Base Earn and 0x Swap plans."""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any, Dict, List, Optional

from .live_record import HIRE_BUILDER_CODE_DATA_SUFFIX, count_builder_code_suffix

PLAN_GUARD_FINDING_CODES = (
    "PLAN_EMPTY", "PLAN_TOO_LARGE", "PLAN_NESTING_TOO_DEEP", "CALL_MALFORMED",
    "CALL_TARGET_INVALID", "CALL_TARGET_NOT_ALLOWED", "CALL_DATA_INVALID",
    "CALL_DELEGATECALL_BLOCKED", "CALL_SELECTOR_UNRECOGNIZED", "CALL_ASSET_NOT_ALLOWED",
    "CALL_AMOUNT_EXCEEDS_CAP", "CALL_SPENDER_NOT_ALLOWED", "APPROVAL_MALFORMED",
    "APPROVAL_SPENDER_NOT_ALLOWED", "APPROVAL_UNLIMITED", "APPROVAL_EXCEEDS_CAP",
    "DATA_SUFFIX_INVALID", "DATA_SUFFIX_DUPLICATED", "DATA_SUFFIX_MISSING",
)

MAX_CALLS = 50
MAX_NESTING = 2
MAX_UINT256 = (1 << 256) - 1
APPROVE = "0x095ea7b3"
SET_APPROVAL_FOR_ALL = "0xa22cb465"
DELEGATECALL = "0x5c60da1b"
TRANSFER_FROM = "0x23b872dd"
KNOWN_SELECTORS = {
    APPROVE, SET_APPROVAL_FOR_ALL, "0xa9059cbb", TRANSFER_FROM, "0xd0e30db0",
    "0x2e1a7d4d", "0x6e553f65", "0xba087652", "0xb460af94",
}

_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX = re.compile(r"^0x[0-9a-fA-F]*$")
_DECIMAL = re.compile(r"^(0|[1-9]\d{0,77})$")


def _to_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and _DECIMAL.fullmatch(value):
        return int(value)
    return None


def _lower_list(value: Any) -> List[str]:
    return [entry.lower() for entry in value if isinstance(entry, str)] if isinstance(value, (list, tuple)) else []


def _word(data: str, index: int) -> Optional[str]:
    start = 10 + index * 64
    end = start + 64
    return data[start:end] if len(data) >= end else None


def _address_from_word(word: Optional[str]) -> Optional[str]:
    if not isinstance(word, str) or not re.fullmatch(r"0{24}[0-9a-fA-F]{40}", word):
        return None
    return "0x" + word[24:].lower()


def evaluate_call_plan(plan: Any, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    policy = policy or {}
    findings: List[Dict[str, Any]] = []

    def add(index: int, code: str, message: str) -> None:
        findings.append({"index": index, "code": code, "message": message})

    if isinstance(plan, list):
        calls = plan
    elif isinstance(plan, dict) and isinstance(plan.get("calls"), list):
        calls = plan["calls"]
    else:
        calls = []
    total = len(calls)
    max_calls = policy.get("maxCalls")
    max_calls = min(max_calls, MAX_CALLS) if isinstance(max_calls, int) and max_calls > 0 else MAX_CALLS
    max_nesting = policy.get("maxNestingDepth")
    max_nesting = min(max_nesting, MAX_NESTING) if isinstance(max_nesting, int) and max_nesting >= 0 else MAX_NESTING
    allowed_targets = _lower_list(policy.get("allowedTargets"))
    allowed_assets = _lower_list(policy.get("allowedAssets"))
    allowed_spenders = _lower_list(policy.get("allowedSpenders"))
    allowed_selectors = _lower_list(policy.get("allowedSelectors"))
    max_amount = _to_int(policy.get("maxAmount")) if policy.get("maxAmount") is not None else None
    suffix = HIRE_BUILDER_CODE_DATA_SUFFIX[2:].lower()

    occurrences = 0
    occurrence_indexes: List[int] = []
    invalid_suffix = False
    if total == 0:
        add(-1, "PLAN_EMPTY", "The plan has no calls.")
    if total > max_calls:
        add(-1, "PLAN_TOO_LARGE", f"The plan has {total} calls; the limit is {max_calls}.")

    for index, raw in enumerate(calls):
        if not isinstance(raw, dict):
            add(index, "CALL_MALFORMED", "Each call must be an object.")
            continue
        if "calls" in raw and isinstance(raw.get("calls"), (list, dict)):
            add(index, "PLAN_NESTING_TOO_DEEP", "Nested calls are not allowed in this plan.")
            continue
        target = raw.get("to")
        if not isinstance(target, str) or not _ADDRESS.fullmatch(target):
            add(index, "CALL_TARGET_INVALID", "The call target is not a 0x address.")
        elif allowed_targets and target.lower() not in allowed_targets:
            add(index, "CALL_TARGET_NOT_ALLOWED", "The call target is not in the allowed target list.")
        if "value" in raw and _to_int(raw.get("value")) is None:
            add(index, "CALL_MALFORMED", "The call value must be a non-negative whole integer.")
        data = raw.get("data")
        if not isinstance(data, str) or not _HEX.fullmatch(data) or len(data) % 2 != 0:
            add(index, "CALL_DATA_INVALID", "The call data must be even-length 0x hex.")
            continue
        if len(data) < 10:
            add(index, "CALL_DATA_INVALID", "The call data is shorter than a selector.")
            continue
        selector = data[:10].lower()
        found = count_builder_code_suffix(data)
        if found > 0:
            occurrences += 1
            occurrence_indexes.append(index)
            if found > 1:
                add(index, "DATA_SUFFIX_DUPLICATED", "The Builder Code suffix appears more than once.")
            if found == 1 and not data.lower().endswith(suffix):
                invalid_suffix = True
        body = data[: len(data) - len(suffix)] if found >= 1 and data.lower().endswith(suffix) else data
        if selector == DELEGATECALL:
            add(index, "CALL_DELEGATECALL_BLOCKED", "Delegatecall selectors are not allowed.")
        if allowed_selectors:
            if selector not in allowed_selectors:
                add(index, "CALL_SELECTOR_UNRECOGNIZED", "The call selector is not in the allowed selector list.")
        elif selector not in KNOWN_SELECTORS and selector != DELEGATECALL:
            add(index, "CALL_SELECTOR_UNRECOGNIZED", "The call selector is not recognized by the plan guard.")
        if selector in (APPROVE, SET_APPROVAL_FOR_ALL):
            first = _address_from_word(_word(body, 0))
            second = _word(body, 1)
            if not first or not second:
                add(index, "APPROVAL_MALFORMED", "The approval call could not be decoded.")
            elif selector == APPROVE:
                amount = int(second, 16)
                if allowed_spenders and first not in allowed_spenders:
                    add(index, "APPROVAL_SPENDER_NOT_ALLOWED", "The approval spender is not allowed.")
                if amount == MAX_UINT256:
                    add(index, "APPROVAL_UNLIMITED", "Unlimited approvals are not allowed.")
                if max_amount is not None and amount > max_amount:
                    add(index, "APPROVAL_EXCEEDS_CAP", "The approval amount exceeds the cap.")
            elif allowed_spenders and first not in allowed_spenders:
                add(index, "APPROVAL_SPENDER_NOT_ALLOWED", "The approval operator is not allowed.")
        elif allowed_spenders and selector == TRANSFER_FROM:
            to = _address_from_word(_word(body, 1))
            if to and to not in allowed_spenders:
                add(index, "CALL_SPENDER_NOT_ALLOWED", "The call spender is not allowed.")
        if allowed_assets and isinstance(target, str) and selector not in (APPROVE, SET_APPROVAL_FOR_ALL, DELEGATECALL):
            if target.lower() not in allowed_assets:
                add(index, "CALL_ASSET_NOT_ALLOWED", "The call target is not an allowed asset.")
        if max_amount is not None and allowed_assets and isinstance(target, str) and selector not in (APPROVE, SET_APPROVAL_FOR_ALL):
            amount_word = _word(body, 1 if selector in ("0x6e553f65", "0xb460af94", "0xba087652") else 0)
            if amount_word and int(amount_word, 16) > max_amount:
                add(index, "CALL_AMOUNT_EXCEEDS_CAP", "The call amount exceeds the cap.")

    if occurrences == 0 and total > 0:
        add(-1, "DATA_SUFFIX_MISSING", "The plan has no Builder Code suffix.")
    if occurrences > 1:
        add(-1, "DATA_SUFFIX_DUPLICATED", "The plan has more than one Builder Code suffix.")
    if invalid_suffix:
        add(-1, "DATA_SUFFIX_INVALID", "A Builder Code suffix is malformed.")
    return {
        "ok": len(findings) == 0,
        "findings": findings,
        "builderCodeSuffix": {
            "count": occurrences,
            "occurrences": occurrence_indexes,
            "valid": occurrences == 1 and not invalid_suffix and total > 0,
            "expected": HIRE_BUILDER_CODE_DATA_SUFFIX,
        },
        "calls": total,
    }


def check_call_plan_remote(plan: Any, endpoint: str = "/api/x402/precheck/contract", base_url: str = "https://valid8tion.xyz", timeout_ms: int = 10_000, policy: Optional[Dict[str, Any]] = None, opener: Any = None) -> Dict[str, Any]:
    local = evaluate_call_plan(plan, policy)
    if not re.match(r"^/(?!/)", endpoint):
        return {"ok": False, "status": 0, "evaluation": local, "remote": {"error": "endpoint_malformed"}}
    calls = plan if isinstance(plan, list) else plan.get("calls", []) if isinstance(plan, dict) else []
    payload: Dict[str, Any] = {"calls": calls}
    if policy:
        payload["policy"] = policy
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{endpoint}",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"accept": "application/json", "content-type": "application/json"},
    )
    try:
        if opener is not None:
            with opener(request, timeout=timeout_ms / 1000) as response:
                status = getattr(response, "status", 200)
                raw = response.read().decode("utf-8", "replace")
        else:
            with urllib.request.urlopen(request, timeout=timeout_ms / 1000) as response:
                status = getattr(response, "status", 200)
                raw = response.read().decode("utf-8", "replace")
        try:
            remote = json.loads(raw) if raw else None
        except Exception:
            remote = None
        return {"ok": 200 <= status < 300, "status": status, "evaluation": local, "remote": remote}
    except Exception:
        return {"ok": False, "status": 0, "evaluation": local, "remote": {"error": "plan_check_unreachable"}}
