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
