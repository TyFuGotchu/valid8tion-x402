"""Client helpers for Base focus-area fields on contract precheck responses."""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any, Dict, Optional

CONTRACT_PRECHECK_ROUTE = "/api/x402/precheck/contract"
TRADE_PERMITS_ROUTE = "/api/v1/trade-permits"

TOKENIZED_STOCK_FIELDS = (
    "pendingMultiplier", "pausedFeatures", "oraclePaused", "feedStaleness", "offHoursGapBps", "holderEligibility",
)
LAUNCHPAD_B20_FIELDS = (
    "issuer", "adminRoles", "pausePowers", "blocklistControls", "policyControls", "supplyCap", "announcement",
)

_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")


def with_contract_precheck_focus_fields(response: Dict[str, Any]) -> Dict[str, Any]:
    return dict(response)


def has_tokenized_stock_fields(value: Any) -> bool:
    return isinstance(value, dict) and any(key in value and value.get(key) is not None for key in TOKENIZED_STOCK_FIELDS)


def has_launchpad_b20_fields(value: Any) -> bool:
    return isinstance(value, dict) and any(key in value and value.get(key) is not None for key in LAUNCHPAD_B20_FIELDS)


def holder_eligibility_allows(value: Any) -> bool:
    holder = value.get("holderEligibility") if isinstance(value, dict) else None
    if not isinstance(holder, dict):
        return True
    for role in ("holder", "sender", "receiver"):
        entry = holder.get(role)
        if isinstance(entry, dict) and entry.get("eligible") is False:
            return False
    return True


def precheck_contract(request: Any, base_url: str = "https://valid8tion.xyz", timeout_ms: int = 10_000, opener: Any = None) -> Dict[str, Any]:
    if not isinstance(request, dict) or request.get("network") not in ("eip155:8453", "eip155:84532"):
        return {"ok": False, "status": 0, "result": None, "error": "network_not_supported"}
    for key in ("contract", "sender", "receiver", "holder"):
        value = request.get(key)
        if value is not None and (not isinstance(value, str) or not _ADDRESS.fullmatch(value)):
            return {"ok": False, "status": 0, "result": None, "error": f"{key}_malformed"}
    if not isinstance(request.get("contract"), str):
        return {"ok": False, "status": 0, "result": None, "error": "contract_malformed"}
    http_request = urllib.request.Request(
        f"{base_url.rstrip('/')}{CONTRACT_PRECHECK_ROUTE}",
        data=json.dumps(request).encode("utf-8"),
        method="POST",
        headers={"accept": "application/json", "content-type": "application/json"},
    )
    try:
        if opener is not None:
            with opener(http_request, timeout=timeout_ms / 1000) as response:
                status = getattr(response, "status", 200)
                raw = response.read().decode("utf-8", "replace")
        else:
            with urllib.request.urlopen(http_request, timeout=timeout_ms / 1000) as response:
                status = getattr(response, "status", 200)
                raw = response.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            body = None
        if status < 200 or status >= 300 or not isinstance(body, dict):
            return {"ok": False, "status": status, "result": None, "error": f"precheck_http_{status}"}
        return {"ok": True, "status": status, "result": with_contract_precheck_focus_fields(body)}
    except Exception:
        return {"ok": False, "status": 0, "result": None, "error": "precheck_unreachable"}
