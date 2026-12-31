"""Valid8 Hire helpers for agents and wallets.

Agent side: signed assignments and limits, a hired trade-permit guard.
Verification: signed valid8.hire-switch.v1 events.
Wallet side: Smart Sessions permission objects and a plain-language summary.
Tiers: read a holder's Valid8 tier from token count or the dollar ceiling.

Not financial advice. Agents can lose money. Past results do not predict future results.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .live_record import (
    HIRE_BUILDER_CODE,
    HIRE_BUILDER_CODE_DATA_SUFFIX,
    LIVE_RECORD_CHAIN_ID,
    LiveRecordApiError,
    LiveRecordClient,
    TradePermitGuardError,
    _is_int,
    _is_lower_address,
    _load_public_key,
    _verify_ed25519,
    append_builder_code,
    compute_intent_hash,
    compute_state_hash,
    verify_permit,
)
from .receipt_first import canonicalize_jcs

HIRE_PRODUCT = "Valid8 Hire"
HIRE_CHAIN_ID = 8453
HIRE_SPEC_VERSION = "1.0.0"
HIRE_HOST = "https://valid8tion.xyz"
HIRE_ALIAS_HOST = "https://quicksilveralgo.com"

HIRE_SWITCH_SCHEMA = "valid8.hire-switch.v1"
HIRE_PERMISSION_SCHEMA = "valid8.hire-permission.v1"
HIRE_LISTING_SCHEMA = "valid8.hire-listing.v1"
HIRE_PAYMENT_SCHEMA = "valid8.hire-payment.v1"

HIRE_DISCLAIMER = (
    "Not financial advice. Agents can lose money. Past results do not predict future results. "
    "You stay in control of your wallet and can revoke at any time."
)

HIRE_PAY_TO = "0xB303c98412fDE07780D574BFcbB8Be650745D8c7"
HIRE_USDC_ADDRESS = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
HIRE_VLD8_ADDRESS = "0xB0056eD040Fe446e9800ef24fF0eaa13aD6261a2"
HIRE_ROUTER_ALLOWLIST = (
    {
        "address": "0x2626664c2603336e57b271c5c0b26f421741e481",
        "name": "Uniswap V3 SwapRouter02",
        "functions": ["exactInputSingle", "exactInput"],
    },
)
HIRE_DEFAULT_MAX_SLIPPAGE_BPS = 100
HIRE_MIN_MAX_SLIPPAGE_BPS = 10
HIRE_MAX_MAX_SLIPPAGE_BPS = 500
HIRE_MAX_ROSTER = 20
HIRE_GRACE_DAYS = 3

HIRE_ROUTES = {
    "page": "/hire",
    "builderPage": "/hire/builder",
    "listings": "/api/v1/hire/listings",
    "hires": "/api/v1/hire/hires",
    "revoke": "/api/v1/hire/revoke",
    "valuation": "/api/v1/hire/valuation",
    "assignments": "/api/v1/hire/assignments",
    "limits": "/api/v1/hire/limits",
    "roster": "/api/v1/hire/roster",
    "status": "/api/v1/hire/status",
    "trades": "/api/v1/hire/trades",
    "payment": "/api/v1/hire/payment",
    "access": "/api/v1/hire/access",
    "accessSubscribe": "/api/v1/hire/access/subscribe",
    "discovery": "/.well-known/valid8-hire.json",
}

HIRE_GUARD_ABI = (
    "function setRoster(address[] agents)",
    "function setActive(uint8 index)",
    "function revokeAll()",
    "function advance(address account, uint256 steps, address expectedCurrent)",
    "function deactivateAll(address account)",
    "function isActive(address account, address agent) view returns (bool)",
    "function getRoster(address account) view returns (address[] agents, uint8 activeIndex, bool enabled)",
    "event RosterSet(address indexed account, address[] agents)",
    "event ActiveSet(address indexed account, uint8 indexed index, address indexed agent)",
    "event Switched(address indexed account, address indexed previousAgent, address indexed nextAgent, uint8 index)",
    "event DeactivatedAll(address indexed account, address indexed previousAgent)",
    "event RevokedAll(address indexed account)",
)

HIRE_HIGH_RISK_REASONS = (
    "LOSS_LIMIT",
    "PERMIT_MISSING",
    "PERMIT_MISMATCH",
    "CAP_BREACH",
    "LISTING_SUSPENDED",
    "RECORD_CLOSED",
    "PAYMENT_GRACE_EXPIRED",
)

HIRE_MIN_OUT_RULE = (
    "Every swap must set amountOutMinimum >= referenceOut * (1 - maxSlippageBps / 10000). "
    "Reference is the Chainlink feed or allowlisted pool quote for the pair; if no fresh reference is available, the trade is blocked."
)
HIRE_REVOKE_RULE = "User calls HireSwitch.setRoster(empty) or revokeAll() in one transaction."

HIRE_SWITCH_FIELDS = (
    "schema", "hireId", "seq", "wallet", "fromListingId", "toListingId",
    "fromAgentKey", "toAgentKey", "reasons", "switchTxHash", "switchStatus",
    "at", "keyId", "signature",
)

_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ADDRESS_LOWER = re.compile(r"^0x[0-9a-f]{40}$")
_KEYID = re.compile(r"^v8clr_[0-9a-f]{16}$")


def _canonical_values_ok(value: Any, depth: int = 0) -> bool:
    if depth > 32:
        return False
    if value is None:
        return True
    if isinstance(value, (str, bool)):
        return True
    if isinstance(value, int):
        return abs(value) <= 9007199254740991
    if isinstance(value, float):
        return False
    if isinstance(value, (list, tuple)):
        return all(_canonical_values_ok(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _canonical_values_ok(v, depth + 1) for k, v in value.items())
    return False


def build_hire_permission(input_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Build the exact Smart Sessions permission object the site builds."""
    if not isinstance(input_obj, dict):
        raise TypeError("permission input object is required.")
    if not isinstance(input_obj.get("account"), str) or not _ADDRESS.match(input_obj["account"]):
        raise TypeError("account must be an address.")
    if not isinstance(input_obj.get("agentKey"), str) or not _ADDRESS.match(input_obj["agentKey"]):
        raise TypeError("agentKey must be an address.")
    allowed = input_obj.get("allowedTokens")
    if not isinstance(allowed, list) or not allowed or len(allowed) > 50:
        raise TypeError("allowedTokens must be a non-empty list of token addresses.")
    if any(not isinstance(token, str) or not _ADDRESS.match(token) for token in allowed):
        raise TypeError("allowedTokens must contain addresses.")
    max_trade = input_obj.get("maxTradeUsdCents")
    max_daily = input_obj.get("maxDailyUsdCents")
    if not _is_int(max_trade) or max_trade <= 0:
        raise TypeError("maxTradeUsdCents must be a positive integer.")
    if not _is_int(max_daily) or max_daily < max_trade:
        raise TypeError("maxDailyUsdCents must be an integer at or above maxTradeUsdCents.")
    valid_until = input_obj.get("validUntil")
    if not _is_int(valid_until) or valid_until <= 0:
        raise TypeError("validUntil must be an integer unix time.")
    hire_switch = input_obj.get("hireSwitch")
    if hire_switch is not None and (not isinstance(hire_switch, str) or not _ADDRESS.match(hire_switch)):
        raise TypeError("hireSwitch must be an address or null.")
    raw_slippage = input_obj.get("maxSlippageBps", HIRE_DEFAULT_MAX_SLIPPAGE_BPS)
    if raw_slippage is None:
        raw_slippage = HIRE_DEFAULT_MAX_SLIPPAGE_BPS
    if isinstance(raw_slippage, bool) or not isinstance(raw_slippage, (int, float)) or raw_slippage != raw_slippage or raw_slippage in (float("inf"), float("-inf")):
        raise TypeError("maxSlippageBps must be a finite number.")
    max_slippage = max(10, min(500, int(raw_slippage)))
    account = input_obj["account"].lower()
    unique_tokens = list(dict.fromkeys(token.lower() for token in allowed))
    return {
        "schema": HIRE_PERMISSION_SCHEMA,
        "chainId": HIRE_CHAIN_ID,
        "version": "erc7579-smart-sessions-v1",
        "account": account,
        "agent": input_obj["agentKey"].lower(),
        "hireSwitch": hire_switch,
        "activeCheck": "HireSwitch.isActive(account, agent)",
        "calls": [
            {"target": router["address"], "functions": list(router["functions"]), "recipientParam": "recipient=account"}
            for router in HIRE_ROUTER_ALLOWLIST
        ],
        "allowedTokens": unique_tokens,
        "recipient": account,
        "maxTradeUsdCents": max_trade,
        "maxDailyUsdCents": max_daily,
        "maxSlippageBps": max_slippage,
        "minOutRule": HIRE_MIN_OUT_RULE,
        "validUntil": valid_until,
        "maxUsesPerDay": None,
        "revoke": HIRE_REVOKE_RULE,
        "builderCode": HIRE_BUILDER_CODE,
        "dataSuffix": HIRE_BUILDER_CODE_DATA_SUFFIX,
    }


def summarize_hire_permission(permission: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(permission, dict) or permission.get("schema") != HIRE_PERMISSION_SCHEMA:
        raise TypeError("permission object is required.")
    return {
        "agent": permission["agent"],
        "can": [
            "Call allowlisted swap router functions.",
            "Swap allowlisted tokens only.",
            f"Spend up to {permission['maxTradeUsdCents']} USDC cents per trade and {permission['maxDailyUsdCents']} USDC cents per day.",
            "Send the bought tokens to your own smart account.",
        ],
        "cannot": [
            "Withdraw funds.",
            "Approve tokens or call arbitrary contracts.",
            "Change the recipient, roster, caps, or expiry.",
            "Trade after Valid8 deactivates this agent or the permission expires.",
        ],
    }


def build_hire_permissions(input_obj: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(input_obj, dict):
        raise TypeError("input object is required.")
    agents = input_obj.get("agents")
    if not isinstance(agents, list) or not agents or len(agents) > HIRE_MAX_ROSTER:
        raise TypeError(f"agents must contain 1 to {HIRE_MAX_ROSTER} entries.")
    permissions: List[Dict[str, Any]] = []
    summary: List[Dict[str, Any]] = []
    seen = set()
    for entry in agents:
        if not isinstance(entry, dict):
            raise TypeError("each agent entry must be an object.")
        agent_key = str(entry.get("agentKey", "")).lower()
        if agent_key in seen:
            raise TypeError("agent keys must be unique.")
        seen.add(agent_key)
        permission = build_hire_permission({
            "account": input_obj.get("account"),
            "agentKey": entry.get("agentKey"),
            "allowedTokens": input_obj.get("allowedTokens"),
            "maxTradeUsdCents": entry.get("maxTradeUsdCents", input_obj.get("maxTradeUsdCents")),
            "maxDailyUsdCents": entry.get("maxDailyUsdCents", input_obj.get("maxDailyUsdCents")),
            "maxSlippageBps": entry.get("maxSlippageBps", input_obj.get("maxSlippageBps")),
            "validUntil": entry.get("validUntil", input_obj.get("validUntil")),
            "hireSwitch": entry.get("hireSwitch", input_obj.get("hireSwitch")),
        })
        listing_id = entry.get("listingId") if isinstance(entry.get("listingId"), str) and entry.get("listingId") else None
        permissions.append({"agent": permission["agent"], "listingId": listing_id, "permission": permission})
        item = summarize_hire_permission(permission)
        item["listingId"] = listing_id
        summary.append(item)
    return {"permissions": permissions, "summary": summary, "disclaimer": HIRE_DISCLAIMER}


def compute_hire_switch_event_hash(event: Dict[str, Any]) -> str:
    unsigned = {k: v for k, v in event.items() if k != "signature"}
    return hashlib.sha256(canonicalize_jcs(unsigned).encode("utf-8")).hexdigest()


def _normalize_keys(keys: Any) -> List[Tuple[Optional[str], Any]]:
    out: List[Tuple[Optional[str], Any]] = []
    if not isinstance(keys, (list, tuple)):
        return out
    for entry in keys:
        if isinstance(entry, str):
            key = _load_public_key(entry)
            if key is not None:
                out.append((None, key))
        elif isinstance(entry, dict) and isinstance(entry.get("publicKey"), str):
            kid = entry.get("keyId") if isinstance(entry.get("keyId"), str) else None
            if entry.get("keyId") is not None and kid is None:
                continue
            key = _load_public_key(entry["publicKey"])
            if key is not None:
                out.append((kid, key))
    return out


def verify_hire_switch_event(event: Any, keys: Any) -> Dict[str, Any]:
    if not isinstance(event, dict):
        return {"valid": False, "reasons": ["object_malformed"], "schema": None, "keyId": None}
    schema = event.get("schema") if isinstance(event.get("schema"), str) else None
    key_id = event.get("keyId") if isinstance(event.get("keyId"), str) else None
    if schema is None:
        return {"valid": False, "reasons": ["missing_field"], "schema": None, "keyId": key_id}
    if schema != HIRE_SWITCH_SCHEMA:
        return {"valid": False, "reasons": ["schema_mismatch"], "schema": schema, "keyId": key_id}
    reasons: List[str] = []
    if not _canonical_values_ok(event):
        reasons.append("non_canonical")
    if any(key not in HIRE_SWITCH_FIELDS for key in event.keys()):
        reasons.append("unknown_field")
    if any(key not in event for key in HIRE_SWITCH_FIELDS):
        reasons.append("missing_field")
    if not isinstance(event.get("hireId"), str) or not re.fullmatch(r"hire_[0-9a-f]{24}", event.get("hireId", "")):
        reasons.append("hire_id_malformed")
    if not _is_int(event.get("seq")) or event["seq"] < 1:
        reasons.append("seq_malformed")
    wallet = event.get("wallet")
    if not isinstance(wallet, str) or not _ADDRESS_LOWER.match(wallet) or wallet == "0x" + "0" * 40:
        reasons.append("wallet_malformed")
    for key in ("fromListingId", "toListingId"):
        value = event.get(key)
        if value is not None and (not isinstance(value, str) or not value or len(value) > 80):
            reasons.append(f"{key}_malformed")
    for key in ("fromAgentKey", "toAgentKey"):
        value = event.get(key)
        if value is not None and (not isinstance(value, str) or not _ADDRESS_LOWER.match(value)):
            reasons.append(f"{key}_malformed")
    reasons_list = event.get("reasons")
    if not isinstance(reasons_list, list) or len(reasons_list) > 64:
        reasons.append("reasons_malformed")
    elif any(not isinstance(item, str) or item not in HIRE_HIGH_RISK_REASONS for item in reasons_list) or len(set(reasons_list)) != len(reasons_list):
        reasons.append("reasons_malformed")
    tx_hash = event.get("switchTxHash")
    if tx_hash is not None and (not isinstance(tx_hash, str) or not re.fullmatch(r"0x[0-9a-f]{64}", tx_hash)):
        reasons.append("switch_tx_hash_malformed")
    if event.get("switchStatus") not in ("sent", "pending_operator_key", "not_required"):
        reasons.append("switch_status_malformed")
    if event.get("switchStatus") == "sent" and not isinstance(tx_hash, str):
        reasons.append("switch_tx_hash_malformed")
    if not _is_int(event.get("at")) or event["at"] <= 0:
        reasons.append("at_malformed")
    if not isinstance(event.get("keyId"), str) or not event.get("keyId"):
        reasons.append("signature_missing")
    if isinstance(event.get("keyId"), str) and not _KEYID.match(event["keyId"]):
        reasons.append("key_id_mismatch")
    if not isinstance(event.get("signature"), str) or not event.get("signature"):
        reasons.append("signature_missing")
    signature: Optional[bytes] = None
    sig_text = event.get("signature")
    if isinstance(sig_text, str):
        if re.fullmatch(r"[A-Za-z0-9_-]+", sig_text):
            padded = sig_text + "=" * ((4 - len(sig_text) % 4) % 4)
            try:
                import base64

                signature = base64.urlsafe_b64decode(padded.encode("ascii"))
                if len(signature) != 64:
                    reasons.append("signature_malformed")
            except Exception:
                reasons.append("signature_malformed")
        else:
            reasons.append("signature_malformed")
    if not reasons:
        normalized = _normalize_keys(keys)
        if not normalized:
            reasons.append("signing_key_unavailable")
        else:
            candidates = [(kid, key) for kid, key in normalized if kid is None or kid == event.get("keyId")]
            if not candidates:
                reasons.append("key_id_mismatch")
            else:
                unsigned = {k: v for k, v in event.items() if k != "signature"}
                payload = canonicalize_jcs(unsigned).encode("utf-8")
                if not any(_verify_ed25519(key, payload, signature or b"") for _kid, key in candidates):
                    reasons.append("signature_invalid")
    unique = list(dict.fromkeys(reasons))
    return {"valid": len(unique) == 0, "reasons": unique, "schema": schema, "keyId": key_id}


# ----------------------------------------------------------------------
# Agent side
# ----------------------------------------------------------------------

def hire_agent_auth_message(agent: str, timestamp: int, nonce: str, scope: str) -> str:
    return "\n".join([
        "Valid8 Hire agent access",
        f"Agent: {agent.lower()}",
        f"Scope: {scope}",
        f"Timestamp: {timestamp}",
        f"Nonce: {nonce}",
    ])


def minimum_out_for_reference(reference_out: int, max_slippage_bps: int) -> int:
    if isinstance(reference_out, bool) or not isinstance(reference_out, int) or reference_out < 0:
        raise TypeError("reference_out must be a non-negative integer.")
    if not isinstance(max_slippage_bps, (int, float)) or max_slippage_bps != max_slippage_bps:
        raise TypeError("max_slippage_bps must be finite.")
    bps = max(0, min(10000, int(max_slippage_bps)))
    if reference_out <= 0:
        return 0
    return (reference_out * (10000 - bps)) // 10000


def minimum_out_satisfies(reference_out: int, amount_out_minimum: int, max_slippage_bps: int) -> bool:
    return amount_out_minimum >= minimum_out_for_reference(reference_out, max_slippage_bps)


class HireAgentClient:
    """Signed agent client for Hire assignments and limits."""

    def __init__(
        self,
        agent_key: str,
        sign_message: Callable[[str], str],
        *,
        base_url: str = HIRE_HOST,
        fetch: Optional[Callable[[str, str, Dict[str, str], Optional[str], float], Tuple[int, str]]] = None,
        integrator: Optional[str] = None,
        timeout: float = 8.0,
        now: Optional[Callable[[], int]] = None,
        nonce: Optional[Callable[[], str]] = None,
    ) -> None:
        if not isinstance(agent_key, str) or not _ADDRESS.match(agent_key):
            raise TypeError("agent_key must be an address.")
        if not callable(sign_message):
            raise TypeError("sign_message must be callable.")
        if not isinstance(base_url, str) or not re.match(r"^https://[^\s/]+", base_url.strip()):
            raise ValueError("base_url must be an https URL.")
        self.agent_key = agent_key.lower()
        self._sign_message = sign_message
        self.base_url = base_url.strip().rstrip("/")
        from .live_record import _default_fetch

        self._fetch = fetch or _default_fetch
        self.integrator = integrator
        if not isinstance(timeout, (int, float)) or timeout <= 0 or timeout > 120000:
            raise ValueError("timeout must be 1 to 120000 seconds.")
        self.timeout = float(timeout)
        self._clock = now or (lambda: int(time.time()))
        self._nonce = nonce or (lambda: secrets.token_hex(16))

    def _request(self, scope: str, path: str, query: Optional[Dict[str, Optional[str]]] = None) -> Dict[str, Any]:
        timestamp = int(self._clock())
        if not _is_int(timestamp) or timestamp <= 0:
            raise TypeError("clock must return positive unix seconds.")
        nonce = self._nonce()
        if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{16,64}", nonce):
            raise TypeError("nonce must be 16 to 64 lowercase hex characters.")
        message = hire_agent_auth_message(self.agent_key, timestamp, nonce, scope)
        signature = self._sign_message(message)
        if not isinstance(signature, str) or not re.fullmatch(r"0x[0-9a-fA-F]{128,16386}", signature.strip()):
            raise TypeError("sign_message must return an EIP-191 hex signature.")
        url = self.base_url + path
        if query:
            pairs = [f"{key}={value}" for key, value in query.items() if value]
            if pairs:
                url += "?" + "&".join(pairs)
        headers = {
            "accept": "application/json",
            "x-valid8-agent": self.agent_key,
            "x-valid8-timestamp": str(timestamp),
            "x-valid8-nonce": nonce,
            "x-valid8-signature": signature.strip(),
        }
        if isinstance(self.integrator, str) and self.integrator.strip():
            headers["X-Valid8-Integrator"] = self.integrator.strip()
        status, text = self._fetch("GET", url, headers, None, self.timeout)
        try:
            body = json.loads(text) if text else None
        except Exception:
            raise LiveRecordApiError("Hire response was not valid JSON.", status, None)
        if status < 200 or status >= 300:
            record = body if isinstance(body, dict) else {}
            code = record.get("code") if isinstance(record.get("code"), str) else (record.get("error") if isinstance(record.get("error"), str) else None)
            message_text = record.get("message") if isinstance(record.get("message"), str) else f"Hire API returned HTTP {status}."
            raise LiveRecordApiError(message_text, status, code)
        if not isinstance(body, dict):
            raise LiveRecordApiError("Hire response was not a JSON object.", status, None)
        return body

    def get_hire_assignments(self) -> Dict[str, Any]:
        body = self._request("assignments", HIRE_ROUTES["assignments"])
        body["assignments"] = body.get("assignments") if isinstance(body.get("assignments"), list) else []
        return body

    def get_hire_limits(self, hire_id: Optional[str] = None, account: Optional[str] = None) -> Dict[str, Any]:
        if hire_id is not None and (not isinstance(hire_id, str) or not re.fullmatch(r"hire_[0-9a-f]{24}", hire_id)):
            raise TypeError("hireId must be a hire id.")
        if account is not None and (not isinstance(account, str) or not _ADDRESS.match(account)):
            raise TypeError("account must be an address.")
        return self._request("limits", HIRE_ROUTES["limits"], {"hireId": hire_id, "account": account.lower() if account else None})


def get_hire_assignments(
    agent_key: str,
    sign_message: Callable[[str], str],
    **kwargs: Any,
) -> Dict[str, Any]:
    return HireAgentClient(agent_key, sign_message, **kwargs).get_hire_assignments()


def get_hire_limits(
    agent_key: str,
    sign_message: Callable[[str], str],
    hire_id: Optional[str] = None,
    account: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    return HireAgentClient(agent_key, sign_message, **kwargs).get_hire_limits(hire_id=hire_id, account=account)


def _extract_tx_hash(result: Any) -> Optional[str]:
    if isinstance(result, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", result):
        return result.lower()
    if isinstance(result, dict):
        for key in ("txHash", "hash", "transactionHash"):
            value = result.get(key)
            if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", value):
                return value.lower()
    return None


def _background_submit(client: LiveRecordClient, permit_id: str, tx_hash: str) -> None:
    def run() -> None:
        try:
            client.submit_execution(permit_id, tx_hash)
        except Exception:
            pass

    threading.Thread(target=run, daemon=True).start()


def with_hired_trade_permit(sign: Callable[[Dict[str, Any]], Any], options: Dict[str, Any]) -> Dict[str, Any]:
    if not callable(sign):
        raise TypeError("sign must be callable.")
    if not isinstance(options, dict):
        raise TypeError("options object is required.")
    client = options.get("client")
    if not isinstance(client, LiveRecordClient):
        raise TypeError("client must be a LiveRecordClient.")
    agent_client = options.get("agent")
    if isinstance(agent_client, dict):
        agent_client = HireAgentClient(
            agent_client.get("agentKey"),
            agent_client.get("signMessage"),
            base_url=agent_client.get("baseUrl", HIRE_HOST),
            fetch=agent_client.get("fetch"),
            integrator=agent_client.get("integrator"),
            timeout=agent_client.get("timeoutMs", 8.0) / 1000 if agent_client.get("timeoutMs") else agent_client.get("timeout", 8.0),
            now=agent_client.get("now"),
            nonce=agent_client.get("nonce"),
        )
    if not isinstance(agent_client, HireAgentClient):
        raise TypeError("agent must be a HireAgentClient or options mapping.")
    account = options.get("account")
    if not isinstance(account, str) or not _ADDRESS.match(account):
        raise TypeError("account must be an address.")
    account = account.lower()
    mode = options.get("mode")
    if mode not in ("shadow", "enforce"):
        raise TypeError("mode must be shadow or enforce.")
    keys = options.get("keys")
    if not isinstance(keys, (list, tuple)) or not keys:
        raise TypeError("keys must be a non-empty list of verification keys.")
    request = options.get("request")
    if not isinstance(request, dict):
        raise TypeError("request object is required.")
    now = options.get("now")
    if now is None:
        now = int(time.time())
    if not _is_int(now) or now <= 0:
        raise TypeError("now must be a positive integer unix time.")
    report: Dict[str, Any] = {
        "stage": "assignment", "mode": mode, "signed": False, "hireId": None,
        "account": account, "agent": agent_client.agent_key, "decision": None,
        "reasons": [], "permitId": None, "txHash": None, "error": None,
    }

    def emit(**patch: Any) -> None:
        report.update(patch)
        callback = options.get("onReport") or options.get("on_report")
        if callable(callback):
            try:
                callback(dict(report))
            except Exception:
                pass

    def refuse(code: str, message: str, reasons: Optional[List[str]] = None, permit: Optional[Dict[str, Any]] = None) -> None:
        emit(error=code, reasons=reasons or [], permitId=(permit or {}).get("permitId") or report.get("permitId"))
        raise TradePermitGuardError(code, message, permit, reasons or [])

    shadow = mode == "shadow"
    try:
        assignments_body = agent_client.get_hire_assignments()
        assignments = assignments_body.get("assignments") or []
    except Exception as error:
        if not shadow:
            refuse("NETWORK_ERROR", f"Assignment request failed: {error}", ["NETWORK_ERROR"])
        assignments = []
    assignment = None
    for item in assignments:
        if not isinstance(item, dict):
            continue
        if str(item.get("account", "")).lower() != account:
            continue
        if item.get("status") != "active":
            continue
        if options.get("hireId") and item.get("hireId") != options.get("hireId"):
            continue
        if options.get("listingId") and item.get("listingId") != options.get("listingId"):
            continue
        assignment = item
        break
    if assignment is None:
        emit(stage="assignment", reasons=["INACTIVE_AGENT"])
        if not shadow:
            refuse("INACTIVE_AGENT", "No active assignment matches this account and agent.", ["INACTIVE_AGENT"])
    else:
        emit(stage="assignment", hireId=assignment.get("hireId"), reasons=[])

    limit_reasons: List[str] = []
    request_wallet = str(request.get("wallet", account)).lower()
    if request_wallet != account:
        limit_reasons.append("WALLET_MISMATCH")
    record_id = request.get("recordId") or options.get("recordId")
    if options.get("recordId") and request.get("recordId") and options.get("recordId") != request.get("recordId"):
        limit_reasons.append("RECORD_MISMATCH")
    sell_token = str(request.get("sellToken", "")).lower()
    buy_token = str(request.get("buyToken", "")).lower()
    spender = str(request.get("spender", "")).lower()
    recipient = str(request.get("recipient", "")).lower()
    if recipient != account:
        limit_reasons.append("RECIPIENT_MISMATCH")
    if spender not in [router["address"].lower() for router in HIRE_ROUTER_ALLOWLIST]:
        limit_reasons.append("SPENDER_NOT_ALLOWED")
    if assignment is not None:
        limits = assignment.get("limits") or {}
        allowed = [str(t).lower() for t in (limits.get("allowedTokens") or (assignment.get("permitPolicy") or {}).get("allowedTokens") or [])]
        if sell_token not in allowed or buy_token not in allowed:
            limit_reasons.append("TOKEN_NOT_ALLOWED")
    min_buy = request.get("minBuyAmountRaw")
    if not isinstance(min_buy, str) or not re.fullmatch(r"[1-9]\d{0,77}", min_buy):
        limit_reasons.append("MIN_OUTPUT_REQUIRED")
    elif options.get("referenceOut") is not None:
        try:
            reference = options["referenceOut"]
            reference = reference if isinstance(reference, int) and not isinstance(reference, bool) else int(str(reference))
        except Exception:
            reference = 0
            if "MIN_OUTPUT_REQUIRED" not in limit_reasons:
                limit_reasons.append("MIN_OUTPUT_REQUIRED")
        if reference > 0:
            slippage = options.get("maxSlippageBps")
            if slippage is None and assignment is not None:
                slippage = (assignment.get("permission") or {}).get("maxSlippageBps", HIRE_DEFAULT_MAX_SLIPPAGE_BPS)
            if slippage is None:
                slippage = HIRE_DEFAULT_MAX_SLIPPAGE_BPS
            if not minimum_out_satisfies(reference, int(min_buy), slippage):
                if "MIN_OUTPUT_REQUIRED" not in limit_reasons:
                    limit_reasons.append("MIN_OUTPUT_REQUIRED")
    request_policy: Dict[str, Any] = dict(request.get("policy") or {}) if isinstance(request.get("policy"), dict) else {}
    if assignment is not None:
        limits = assignment.get("limits") or {}
        hire_tokens = [str(t).lower() for t in (limits.get("allowedTokens") or [])]
        base_tokens = [str(t).lower() for t in request_policy.get("allowedTokens")] if isinstance(request_policy.get("allowedTokens"), list) else None
        request_policy["allowedTokens"] = [t for t in base_tokens if t in hire_tokens] if base_tokens is not None else hire_tokens
        for key in ("maxTradeUsdCents", "maxDailyUsdCents"):
            base_value = request_policy.get(key)
            limit_value = limits.get("maxTradeUsdCents" if key == "maxTradeUsdCents" else "maxDailyUsdCents")
            if _is_int(limit_value):
                if _is_int(base_value):
                    request_policy[key] = min(base_value, limit_value)
                else:
                    request_policy[key] = limit_value
        if not request_policy.get("allowedTokens"):
            limit_reasons.append("TOKEN_NOT_ALLOWED")
    if limit_reasons:
        emit(stage="limits", reasons=limit_reasons)
        if not shadow:
            refuse("HIRE_LIMIT", f"Hire limits rejected the swap: {', '.join(limit_reasons)}.", limit_reasons)

    reader = options.get("reader")
    if reader is not None:
        try:
            is_active = reader.isActive(account, report["agent"]) if hasattr(reader, "isActive") else reader(account, report["agent"])
            active = bool(is_active)
        except Exception:
            active = False
        if not active:
            emit(stage="active", reasons=["INACTIVE_AGENT"])
            if not shadow:
                refuse("INACTIVE_AGENT", "HireSwitch reports this agent is not active for the account.", ["INACTIVE_AGENT"])

    permit_request = dict(request)
    permit_request["wallet"] = account
    if record_id is not None:
        permit_request["recordId"] = record_id
    permit_request["policy"] = request_policy
    permit_request["mode"] = mode
    permit: Optional[Dict[str, Any]] = None
    try:
        permit = client.create_trade_permit(permit_request)
        emit(stage="permit", permitId=permit.get("permitId"))
    except Exception as error:
        if not shadow:
            refuse("NETWORK_ERROR", f"Permit request failed: {error}", ["NETWORK_ERROR"])
    if permit is not None:
        verified = verify_permit(permit, keys, now)
        reasons = list(verified["reasons"])
        if permit.get("wallet") != account:
            reasons.append("WALLET_MISMATCH")
        expected_intent = compute_intent_hash({
            "chainId": permit.get("chainId"), "wallet": account,
            "sellToken": sell_token, "buyToken": buy_token,
            "sellAmountRaw": request.get("sellAmountRaw"), "minBuyAmountRaw": min_buy,
            "spender": spender, "recipient": recipient,
        })
        if permit.get("intentHash") != expected_intent:
            reasons.append("INTENT_MISMATCH")
        if _is_int(permit.get("expiresAt")) and permit["expiresAt"] <= now:
            reasons.append("EXPIRED")
        state_reader = options.get("stateReader") or options.get("state_reader")
        if callable(state_reader):
            try:
                state = state_reader()
                state_hash = state if isinstance(state, str) else (compute_state_hash(state) if isinstance(state, dict) else None)
                if not state_hash:
                    reasons.append("STATE_UNAVAILABLE")
                elif state_hash != permit.get("stateHash"):
                    reasons.append("STATE_CHANGED")
            except Exception:
                reasons.append("STATE_UNAVAILABLE")
        if reasons:
            emit(stage="verify", reasons=reasons, decision=permit.get("decision"))
            if not shadow:
                refuse("VERIFICATION_FAILED", f"Permit checks failed: {', '.join(reasons)}.", reasons, permit)
        if permit.get("decision") != "allow":
            decision_reasons = permit.get("reasons") or []
            emit(stage="verify", reasons=decision_reasons, decision=permit.get("decision"))
            if not shadow:
                decision = permit.get("decision")
                refuse("PERMIT_HOLD" if decision == "hold" else "PERMIT_UNKNOWN", f"Permit decision is {decision}: {', '.join(decision_reasons) or 'no reason'}.", decision_reasons, permit)
    elif not shadow:
        refuse("NETWORK_ERROR", "Permit request did not return a permit.", ["NETWORK_ERROR"])

    context: Dict[str, Any] = {
        "permit": permit or {"permitId": "", "decision": "unknown"},
        "request": permit_request,
        "intentHash": compute_intent_hash({
            "chainId": (permit or {}).get("chainId", HIRE_CHAIN_ID), "wallet": account,
            "sellToken": sell_token, "buyToken": buy_token,
            "sellAmountRaw": request.get("sellAmountRaw"), "minBuyAmountRaw": min_buy,
            "spender": spender, "recipient": recipient,
        }),
        "mode": mode,
        "decision": (permit or {}).get("decision", "unknown"),
        "reasons": (permit or {}).get("reasons") or [],
        "verified": bool(permit and verify_permit(permit, keys, now)["valid"]),
        "dataSuffix": HIRE_BUILDER_CODE_DATA_SUFFIX,
        "appendBuilderCode": append_builder_code,
        **(options.get("metadata") or {}),
    }
    transactions: List[Dict[str, Any]] = []
    builder = options.get("buildTransactions") or options.get("build_transactions")
    if callable(builder):
        built = builder(context)
        if not isinstance(built, list) or len(built) > 100:
            raise TypeError("buildTransactions must return a list of up to 100 transactions.")
        for tx in built:
            if not isinstance(tx, dict):
                raise TypeError("each transaction must be an object.")
            if tx.get("to") is None:
                raise TypeError("each transaction must have a to field.")
            copy = dict(tx)
            data = copy.get("data")
            if isinstance(data, str) and re.fullmatch(r"0x[0-9a-fA-F]*", data):
                copy["data"] = append_builder_code(data)
            copy["dataSuffix"] = HIRE_BUILDER_CODE_DATA_SUFFIX
            transactions.append(copy)
    context["transactions"] = transactions
    try:
        result = sign(context)
    except Exception:
        emit(stage="sign", error="SIGN_FAILED")
        raise
    tx_hash = _extract_tx_hash(result)
    emit(stage="sign", signed=True, decision=(permit or {}).get("decision", "unknown"), txHash=tx_hash)
    submit = options.get("submitExecution", options.get("submit_execution", True))
    if tx_hash and permit and permit.get("permitId") and submit is not False:
        _background_submit(client, permit["permitId"], tx_hash)
    return {"signed": True, "result": result, "permit": permit, "report": report, "transactions": transactions}


# ----------------------------------------------------------------------
# Tier helper (the Hire tier helpers need the Valid8 token constants)
# ----------------------------------------------------------------------

VLD8_TOKEN_DECIMALS = 18
VLD8_TIER_USD_MAP = (
    {"id": 1, "key": "holder", "name": "Tier 1", "usdCents": 2500, "tokenCount": 10_000, "slots": 2, "cadenceSeconds": 900, "monthlyUsdcCents": 900, "heldUsdCents": 2500},
    {"id": 2, "key": "pro", "name": "Tier 2", "usdCents": 10_000, "tokenCount": 50_000, "slots": 3, "cadenceSeconds": 300, "monthlyUsdcCents": 2900, "heldUsdCents": 10_000},
    {"id": 3, "key": "scale", "name": "Tier 3", "usdCents": 50_000, "tokenCount": 250_000, "slots": 5, "cadenceSeconds": 60, "monthlyUsdcCents": 7900, "heldUsdCents": 50_000},
    {"id": 4, "key": "whale", "name": "Tier 4", "usdCents": 250_000, "tokenCount": 1_000_000, "slots": 10, "cadenceSeconds": 60, "monthlyUsdcCents": 19_900, "heldUsdCents": 250_000},
)


def _parse_uint(value: Any, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"(0|[1-9]\d{0,77})", value):
        raise TypeError(f"{label} must be a decimal integer string.")
    return int(value)


def tokens_needed_for_usd_ceiling(usd_cents: int, price_usd_micros: int) -> Optional[int]:
    if not _is_int(usd_cents) or usd_cents <= 0:
        return None
    if isinstance(price_usd_micros, bool) or not isinstance(price_usd_micros, int) or price_usd_micros <= 0:
        return None
    numerator = usd_cents * 10_000 * (10 ** VLD8_TOKEN_DECIMALS)
    return numerator // price_usd_micros


def hire_tier_for_holder(
    balance_raw: str,
    price_usd_micros: Optional[Any] = None,
    min_balance_raw: Optional[str] = None,
) -> Dict[str, Any]:
    """Read a holder's Valid8 tier from token count or the dollar ceiling, whichever needs fewer tokens.

    Read-only; no network calls. Holding affects Hire slots and review
    cadence. It pays no return.
    """
    balance = _parse_uint(balance_raw, "balanceRaw")
    if min_balance_raw is not None:
        minimum = _parse_uint(min_balance_raw, "minBalanceRaw")
        if minimum < balance:
            balance = minimum
    price = 0
    if price_usd_micros is not None:
        if isinstance(price_usd_micros, bool):
            raise TypeError("priceUsdMicros must be a decimal integer string or integer.")
        if isinstance(price_usd_micros, int):
            price = price_usd_micros
        else:
            price = _parse_uint(price_usd_micros, "priceUsdMicros")
        if price < 0:
            price = 0
    free_result = {
        "id": 0, "key": "free", "name": "Free", "usdCents": 0, "tokenCount": "0",
        "slots": 1, "cadenceSeconds": 3600, "monthlyUsdcCents": 0,
        "qualifiedBy": "free", "heldUsdCents": 0, "heldTokens": "0",
    }
    if balance <= 0:
        return free_result
    wei_per_token = 10 ** VLD8_TOKEN_DECIMALS
    whole_tokens = balance // wei_per_token
    best = None
    best_by = "token_count"
    for entry in VLD8_TIER_USD_MAP:
        if whole_tokens >= entry["tokenCount"]:
            if best is None or entry["id"] > best["id"]:
                best = entry
                best_by = "token_count"
    if price > 0:
        usd_cents = (balance * price) // wei_per_token // 10_000
        for entry in VLD8_TIER_USD_MAP:
            if usd_cents >= entry["usdCents"]:
                if best is None or entry["id"] > best["id"]:
                    best = entry
                    best_by = "usd_ceiling"
    if best is None:
        return free_result
    return {
        "id": best["id"],
        "key": best["key"],
        "name": best["name"],
        "usdCents": best["usdCents"],
        "tokenCount": str(best["tokenCount"]),
        "slots": best["slots"],
        "cadenceSeconds": best["cadenceSeconds"],
        "monthlyUsdcCents": best["monthlyUsdcCents"],
        "qualifiedBy": best_by,
        "heldUsdCents": best["heldUsdCents"],
        "heldTokens": str(best["tokenCount"]),
    }
