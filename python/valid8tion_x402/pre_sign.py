"""Client-side pre-signing window rule for payment authorizations."""

BASE_BLOCK_TIME_SECONDS = 2
DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS = BASE_BLOCK_TIME_SECONDS

_MAX_SAFE_INTEGER = 2 ** 53 - 1


def _whole_non_negative(value):
    return (
        not isinstance(value, bool)
        and isinstance(value, int)
        and 0 <= value <= _MAX_SAFE_INTEGER
    )


def check_authorization_window_before_signing(input=None):
    """Return whether now + expected_settlement_latency < validBefore holds.

    ``input`` is a mapping with ``now``, ``validBefore`` and optional
    ``expectedSettlementLatency`` (whole UNIX seconds). Missing, malformed,
    negative, fractional or non-finite inputs return False. A latency below one
    Base block time (2 seconds) is raised to the minimum.
    """
    if not isinstance(input, dict):
        return False
    try:
        now = input.get("now")
        valid_before = input.get("validBefore")
        if not _whole_non_negative(now) or not _whole_non_negative(valid_before):
            return False
        if "expectedSettlementLatency" not in input:
            latency = DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS
        else:
            raw_latency = input.get("expectedSettlementLatency")
            if not _whole_non_negative(raw_latency):
                return False
            latency = max(raw_latency, BASE_BLOCK_TIME_SECONDS)
        return now + latency < valid_before
    except Exception:
        return False


def _whole_seconds(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= _MAX_SAFE_INTEGER else None
    if isinstance(value, str) and value.isdigit() and (value == "0" or not value.startswith("0")):
        parsed = int(value)
        return parsed if parsed <= _MAX_SAFE_INTEGER else None
    return None


def check_buyer_authorization_valid_before(input=None):
    """Buyer-side pre-sign check: authorization.validBefore <= receipt.expiry.

    Returns a dict with decision (allow|refuse), allow (bool), reasons, validBefore
    and expiry. Uses existing Mode 1 result codes only: MISSING_FIELD for missing
    or malformed values and AUTHORIZATION_OUTLIVES_RECEIPT when validBefore is
    greater than expiry. validBefore equal to expiry is allowed.
    """
    try:
        if not isinstance(input, dict):
            return {"decision": "refuse", "allow": False, "reasons": ["MISSING_FIELD"], "validBefore": None, "expiry": None}
        valid_before = _whole_seconds(input.get("validBefore"))
        expiry = _whole_seconds(input.get("expiry"))
        if valid_before is None or expiry is None:
            return {"decision": "refuse", "allow": False, "reasons": ["MISSING_FIELD"], "validBefore": valid_before, "expiry": expiry}
        if valid_before > expiry:
            return {"decision": "refuse", "allow": False, "reasons": ["AUTHORIZATION_OUTLIVES_RECEIPT"], "validBefore": valid_before, "expiry": expiry}
        return {"decision": "allow", "allow": True, "reasons": [], "validBefore": valid_before, "expiry": expiry}
    except Exception:
        return {"decision": "refuse", "allow": False, "reasons": ["MISSING_FIELD"], "validBefore": None, "expiry": None}
