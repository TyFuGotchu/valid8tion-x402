"""Valid8 Live Record client, offline verification, signer guard and record rule.

Every signed object is RFC 8785 canonical JSON with the existing Ed25519
receipt key and key id. The schema field stays inside the signed payload.
Integers that can exceed 2^53 and all token amounts are decimal strings.
Addresses are lowercase. Times are integer unix seconds. Basis points are
integers. Signed payloads contain no floats.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import threading
import time
import uuid
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .receipt_first import canonicalize_jcs

try:  # pragma: no cover - dependency
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
except Exception:  # pragma: no cover
    Ed25519PublicKey = None  # type: ignore

LIVE_RECORD_PRODUCT = "Valid8 Live Record"
LIVE_RECORD_HOST = "https://valid8tion.xyz"
LIVE_RECORD_ALIAS_HOST = "https://quicksilveralgo.com"
LIVE_RECORD_CHAIN_ID = 8453
LIVE_RECORD_SPEC_VERSION = "1.0.0"

LIVE_RECORD_SCHEMA = "valid8.live-record.v1"
LIVE_STATEMENT_SCHEMA = "valid8.live-statement.v1"
TRADE_PERMIT_SCHEMA = "valid8.trade-permit.v1"
TRADE_EXECUTION_SCHEMA = "valid8.trade-execution.v1"

LIVE_RECORD_METHODOLOGY_VERSION = "valid8-live-record-methodology-v1"
LIVE_RECORD_METHODOLOGY_HASH = "9668163df3f6cb696cb8f9efee9c5c703a90b4b5f66876566356e7a7ca92ff33"
LIVE_RECORD_PERMIT_TTL_SECONDS = 120
LIVE_RECORD_CHALLENGE_TTL_SECONDS = 300
LIVE_RECORD_MAX_PAGE = 100
LIVE_RECORD_MAX_BATCH = 50

LIVE_RECORD_ROUTES = {
    "challenge": "/api/v1/records/challenge",
    "records": "/api/v1/records",
    "record": "/api/v1/records/{recordId}",
    "recordByWallet": "/api/v1/records/by-wallet/{wallet}",
    "recordClose": "/api/v1/records/{recordId}/close",
    "statements": "/api/v1/records/{recordId}/statements",
    "ledger": "/api/v1/records/{recordId}/ledger",
    "verify": "/api/v1/records/verify",
    "batch": "/api/v1/records/batch",
    "stocks": "/api/v1/stocks",
    "stock": "/api/v1/stocks/{address}",
    "offhours": "/api/v1/stocks/offhours",
    "permits": "/api/v1/trade-permits",
    "permitExecution": "/api/v1/trade-permits/{permitId}/execution",
    "discovery": "/.well-known/valid8-live-record.json",
    "vectors": "/live-record/vectors.json",
}

PERMIT_REASON_CODES = (
    "NOT_LISTED",
    "LOOKALIKE",
    "TRANSFER_PAUSED",
    "POLICY_BLOCKED",
    "POLICY_UNKNOWN",
    "FEED_MISSING",
    "FEED_STALE",
    "ORACLE_PAUSED",
    "CORPORATE_ACTION_PENDING",
    "GAP_EXCEEDED",
    "OFFHOURS_GAP_EXCEEDED",
    "TOKEN_NOT_ALLOWED",
    "SPENDER_NOT_ALLOWED",
    "TRADE_LIMIT",
    "DAILY_LIMIT",
    "RECIPIENT_FLAGGED",
    "DATA_UNAVAILABLE",
    "STATE_CHANGED",
    "EXPIRED",
    "AMOUNT_MISMATCH",
    "RECIPIENT_MISMATCH",
)

HIRE_BUILDER_CODE = "bc_32m3uifx"
HIRE_BUILDER_CODE_DATA_SUFFIX = "0x62635f33326d33756966780b0080218021802180218021802180218021"

_RECORD_FIELDS = (
    "schema", "recordId", "chainId", "wallet", "agentId", "track", "name",
    "startBlock", "startTime", "policyHash", "status", "closedBlock", "keyId", "signature",
)
_METRIC_FIELDS = (
    "fills", "volumeUsdCents", "netPnlUsdCents", "returnBps", "maxDrawdownBps",
    "benchmarkReturnBps", "feesUsdCents", "x402SpendUsdCents", "medianExecCostBps",
    "offhoursFills", "offhoursMedianCostBps", "permitsIssued", "permitsMatched",
    "permitsMismatched", "fillsWithoutPermit", "coverageBps", "excludedFills",
)
_STATEMENT_FIELDS = (
    "schema", "recordId", "seq", "prevStatementHash", "fromBlock", "toBlock", "asOf",
    "methodologyHash", "ledgerRoot", "metrics", "status", "keyId", "signature",
)
_PERMIT_FIELDS = (
    "schema", "permitId", "chainId", "wallet", "recordId", "intentHash", "policyHash",
    "stateHash", "stateBlock", "decision", "reasons", "mode", "issuedAt", "expiresAt",
    "keyId", "signature",
)
_EXECUTION_FIELDS = ("schema", "permitId", "txHash", "block", "result", "reasons", "keyId", "signature")

_ADDRESS_LOWER = re.compile(r"^0x[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TX_HASH = re.compile(r"^0x[0-9a-f]{64}$")
_DECIMAL_UINT = re.compile(r"^(0|[1-9]\d{0,77})$")
_KEYID = re.compile(r"^v8clr_[0-9a-f]{16}$")


def _is_record(value: Any) -> bool:
    return isinstance(value, dict)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 9007199254740991


def _is_lower_address(value: Any) -> bool:
    return isinstance(value, str) and bool(_ADDRESS_LOWER.match(value)) and value != "0x" + "0" * 40


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value))


def _is_tx_hash(value: Any) -> bool:
    return isinstance(value, str) and bool(_TX_HASH.match(value))


def _is_decimal_uint(value: Any, max_digits: int = 78) -> bool:
    return isinstance(value, str) and bool(_DECIMAL_UINT.match(value)) and len(value) <= max_digits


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


def live_record_canonical_json(value: Any) -> str:
    return canonicalize_jcs(value)


def live_record_sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonicalize_jcs(value).encode("utf-8")).hexdigest()


def _load_public_key(value: Any) -> Any:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if "BEGIN" in text:
            return load_pem_public_key(text.encode("utf-8"))
        hex_text = text[2:] if text.startswith("0x") else text
        if re.fullmatch(r"[0-9a-fA-F]{64}", hex_text):
            return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_text)) if Ed25519PublicKey else None
        padded = text + "=" * ((4 - len(text) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(raw) if Ed25519PublicKey else None
    except Exception:
        return None
    return None


def _verify_ed25519(public_key: Any, message: bytes, signature: bytes) -> bool:
    if public_key is None or Ed25519PublicKey is None:
        return False
    try:
        public_key.verify(signature, message)
        return True
    except Exception:
        return False


def _normalize_keys(keys: Any) -> List[Tuple[Optional[str], Any]]:
    out: List[Tuple[Optional[str], Any]] = []
    if not isinstance(keys, (list, tuple)):
        return out
    for entry in keys:
        if isinstance(entry, str):
            key = _load_public_key(entry)
            if key is not None:
                out.append((None, key))
        elif isinstance(entry, dict):
            key_id = entry.get("keyId")
            if key_id is not None and (not isinstance(key_id, str) or not key_id):
                continue
            public = entry.get("publicKey")
            if not isinstance(public, str):
                continue
            key = _load_public_key(public)
            if key is not None:
                out.append((key_id if isinstance(key_id, str) else None, key))
    return out


def _field_set_reasons(record: Dict[str, Any], expected: Sequence[str], optional: Sequence[str] = ()) -> List[str]:
    reasons: List[str] = []
    if any(key not in expected and key not in optional for key in record.keys()):
        reasons.append("unknown_field")
    if any(key not in record for key in expected):
        reasons.append("missing_field")
    return reasons


def _reason_list_reasons(value: Any) -> List[str]:
    if not isinstance(value, list) or len(value) > 64:
        return ["reasons_malformed"]
    seen = set()
    for item in value:
        if not isinstance(item, str) or item not in PERMIT_REASON_CODES or item in seen:
            return ["reasons_malformed"]
        seen.add(item)
    return []


def _verify_signed(object_value: Any, expected_schema: str, keys: Any) -> Tuple[List[str], Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    if not _is_record(object_value):
        return ["object_malformed"], None, None, None
    schema = object_value.get("schema") if isinstance(object_value.get("schema"), str) else None
    key_id = object_value.get("keyId") if isinstance(object_value.get("keyId"), str) else None
    if schema is None:
        return ["missing_field"], object_value, key_id, schema
    if schema != expected_schema:
        return ["schema_mismatch"], object_value, key_id, schema
    reasons: List[str] = []
    if not _canonical_values_ok(object_value):
        reasons.append("non_canonical")
    if not isinstance(object_value.get("keyId"), str) or not object_value.get("keyId"):
        reasons.append("signature_missing")
    if not isinstance(object_value.get("signature"), str) or not object_value.get("signature"):
        reasons.append("signature_missing")
    if isinstance(object_value.get("keyId"), str) and not _KEYID.match(object_value["keyId"]):
        reasons.append("key_id_mismatch")
    signature: Optional[bytes] = None
    sig_text = object_value.get("signature")
    if isinstance(sig_text, str):
        if re.fullmatch(r"[A-Za-z0-9_-]+", sig_text):
            padded = sig_text + "=" * ((4 - len(sig_text) % 4) % 4)
            try:
                signature = base64.urlsafe_b64decode(padded.encode("ascii"))
                if len(signature) != 64:
                    reasons.append("signature_malformed")
            except Exception:
                reasons.append("signature_malformed")
        else:
            reasons.append("signature_malformed")
    normalized = _normalize_keys(keys)
    if not reasons:
        if not normalized:
            reasons.append("signing_key_unavailable")
        else:
            candidates = [(kid, key) for kid, key in normalized if kid is None or kid == object_value.get("keyId")]
            if not candidates:
                reasons.append("key_id_mismatch")
            else:
                unsigned = {k: v for k, v in object_value.items() if k != "signature"}
                payload = canonicalize_jcs(unsigned).encode("utf-8")
                matched = False
                for _kid, key in candidates:
                    if _verify_ed25519(key, payload, signature or b""):
                        matched = True
                        break
                if not matched:
                    reasons.append("signature_invalid")
    return reasons, object_value, key_id, schema


def _finalize(reasons: Iterable[str], schema: Optional[str], key_id: Optional[str]) -> Dict[str, Any]:
    unique = list(dict.fromkeys(reasons))
    return {"valid": len(unique) == 0, "reasons": unique, "schema": schema, "keyId": key_id}


def _metrics_value_reasons(raw: Any) -> List[str]:
    if not _is_record(raw):
        return ["metrics_missing"]
    reasons: List[str] = []
    if any(key not in _METRIC_FIELDS for key in raw.keys()):
        reasons.append("unknown_field")
    if any(key not in raw for key in _METRIC_FIELDS):
        reasons.append("missing_field")
    required = (
        "fills", "volumeUsdCents", "netPnlUsdCents", "returnBps", "maxDrawdownBps",
        "feesUsdCents", "x402SpendUsdCents", "offhoursFills", "permitsIssued",
        "permitsMatched", "permitsMismatched", "fillsWithoutPermit", "coverageBps", "excludedFills",
    )
    for key in required:
        if not _is_int(raw.get(key)):
            reasons.append("metrics_malformed")
    for key in ("benchmarkReturnBps", "medianExecCostBps", "offhoursMedianCostBps"):
        value = raw.get(key)
        if value is not None and not _is_int(value):
            reasons.append("metrics_malformed")
    for key in (
        "fills", "volumeUsdCents", "feesUsdCents", "x402SpendUsdCents", "offhoursFills",
        "permitsIssued", "permitsMatched", "permitsMismatched", "fillsWithoutPermit",
        "coverageBps", "excludedFills", "maxDrawdownBps",
    ):
        value = raw.get(key)
        if _is_int(value) and value < 0:
            reasons.append("metrics_malformed")
    if _is_int(raw.get("coverageBps")) and raw["coverageBps"] > 10000:
        reasons.append("metrics_malformed")
    return list(dict.fromkeys(reasons))


def verify_record(record: Any, keys: Any) -> Dict[str, Any]:
    reasons, obj, key_id, schema = _verify_signed(record, LIVE_RECORD_SCHEMA, keys)
    if obj is None or schema != LIVE_RECORD_SCHEMA:
        return {"valid": False, "reasons": reasons, "schema": schema, "keyId": key_id}
    reasons = list(reasons) + _field_set_reasons(obj, _RECORD_FIELDS)
    if not isinstance(obj.get("recordId"), str) or not re.fullmatch(r"rec_[0-9a-f]{24}", obj.get("recordId", "")):
        reasons.append("record_id_malformed")
    if obj.get("chainId") != LIVE_RECORD_CHAIN_ID:
        reasons.append("chain_id_malformed")
    if not _is_lower_address(obj.get("wallet")):
        reasons.append("wallet_malformed")
    if obj.get("agentId") is not None and not (_is_int(obj.get("agentId")) and obj["agentId"] >= 0):
        reasons.append("agent_id_malformed")
    if obj.get("track") not in ("crypto", "stocks"):
        reasons.append("track_malformed")
    name = obj.get("name")
    if not isinstance(name, str) or len(name) < 2 or len(name) > 48 or not re.search(r"[A-Za-z0-9]", name) or any(ord(ch) < 32 or ord(ch) > 126 for ch in name):
        reasons.append("name_malformed")
    if not _is_int(obj.get("startBlock")) or obj["startBlock"] < 0:
        reasons.append("start_block_malformed")
    if not _is_int(obj.get("startTime")) or obj["startTime"] <= 0:
        reasons.append("start_time_malformed")
    if obj.get("policyHash") is not None and not _is_hex64(obj.get("policyHash")):
        reasons.append("policy_hash_malformed")
    if obj.get("status") not in ("active", "closed"):
        reasons.append("status_malformed")
    closed = obj.get("closedBlock")
    if closed is not None and not (_is_int(closed) and closed >= 0):
        reasons.append("closed_block_malformed")
    if obj.get("status") == "closed" and closed is None:
        reasons.append("closed_block_malformed")
    if obj.get("status") == "active" and closed is not None:
        reasons.append("closed_block_malformed")
    return _finalize(reasons, schema, key_id)


def compute_statement_hash(statement: Dict[str, Any]) -> str:
    unsigned = {k: v for k, v in statement.items() if k != "signature"}
    return live_record_sha256_hex(unsigned)


def verify_statement(statement: Any, keys: Any, now: Optional[int] = None) -> Dict[str, Any]:
    del now
    reasons, obj, key_id, schema = _verify_signed(statement, LIVE_STATEMENT_SCHEMA, keys)
    if obj is None or schema != LIVE_STATEMENT_SCHEMA:
        return {"valid": False, "reasons": reasons, "schema": schema, "keyId": key_id}
    reasons = list(reasons) + _field_set_reasons(obj, _STATEMENT_FIELDS)
    if not isinstance(obj.get("recordId"), str) or not re.fullmatch(r"rec_[0-9a-f]{24}", obj.get("recordId", "")):
        reasons.append("record_id_malformed")
    if not _is_int(obj.get("seq")) or obj["seq"] < 1:
        reasons.append("seq_malformed")
    prev = obj.get("prevStatementHash")
    if prev is not None and not _is_hex64(prev):
        reasons.append("prev_statement_hash_malformed")
    if obj.get("seq") == 1 and prev is not None:
        reasons.append("prev_statement_hash_malformed")
    if _is_int(obj.get("seq")) and obj["seq"] > 1 and prev is None:
        reasons.append("prev_statement_hash_malformed")
    if not _is_int(obj.get("fromBlock")) or obj["fromBlock"] < 0:
        reasons.append("from_block_malformed")
    if not _is_int(obj.get("toBlock")) or obj["toBlock"] < 0:
        reasons.append("to_block_malformed")
    if _is_int(obj.get("fromBlock")) and _is_int(obj.get("toBlock")) and obj["toBlock"] < obj["fromBlock"]:
        reasons.append("to_block_malformed")
    if not _is_int(obj.get("asOf")) or obj["asOf"] <= 0:
        reasons.append("as_of_malformed")
    if not isinstance(obj.get("methodologyHash"), str):
        reasons.append("methodology_hash_missing")
    elif obj.get("methodologyHash") != LIVE_RECORD_METHODOLOGY_HASH:
        reasons.append("methodology_hash_mismatch")
    if not _is_hex64(obj.get("ledgerRoot")):
        reasons.append("ledger_root_malformed")
    if obj.get("status") not in ("provisional", "final"):
        reasons.append("status_malformed")
    reasons += _metrics_value_reasons(obj.get("metrics"))
    return _finalize(reasons, schema, key_id)


def verify_statement_chain(statements: Any, keys: Any, now: Optional[int] = None) -> Dict[str, Any]:
    if not isinstance(statements, list) or len(statements) == 0 or len(statements) > 1000:
        return {"valid": False, "reasons": ["chain_malformed"], "schema": None, "keyId": None, "verified": 0}
    reasons: List[str] = []
    verified = 0
    expected_seq = 1
    previous_hash: Optional[str] = None
    first_key: Optional[str] = None
    schema: Optional[str] = None
    for item in statements:
        result = verify_statement(item, keys, now)
        if not result["valid"]:
            reasons.extend(f"statement_{verified + 1}:{reason}" for reason in result["reasons"])
        if not _is_record(item):
            reasons.append("chain_malformed")
            break
        schema = schema or result.get("schema")
        first_key = first_key or result.get("keyId")
        if item.get("seq") != expected_seq:
            reasons.append("chain_seq")
        if expected_seq == 1:
            if item.get("prevStatementHash") is not None:
                reasons.append("prev_hash_mismatch")
        elif item.get("prevStatementHash") != previous_hash:
            reasons.append("prev_hash_mismatch")
        if isinstance(item.get("recordId"), str) and isinstance(statements[0], dict) and item.get("recordId") != statements[0].get("recordId"):
            reasons.append("chain_record_mismatch")
        if result["valid"]:
            verified += 1
        try:
            previous_hash = compute_statement_hash(item)
        except Exception:
            previous_hash = None
        expected_seq += 1
    unique = list(dict.fromkeys(reasons))
    return {"valid": len(unique) == 0 and verified == len(statements), "reasons": unique, "schema": schema, "keyId": first_key, "verified": verified}


def compute_intent_hash(intent: Dict[str, Any]) -> str:
    return live_record_sha256_hex({
        "chainId": intent.get("chainId", LIVE_RECORD_CHAIN_ID),
        "wallet": str(intent.get("wallet", "")).lower(),
        "sellToken": str(intent.get("sellToken", "")).lower(),
        "buyToken": str(intent.get("buyToken", "")).lower(),
        "sellAmountRaw": intent.get("sellAmountRaw"),
        "minBuyAmountRaw": intent.get("minBuyAmountRaw"),
        "spender": str(intent.get("spender", "")).lower(),
        "recipient": str(intent.get("recipient", "")).lower(),
    })


def compute_permit_policy_hash(policy: Optional[Dict[str, Any]] = None) -> str:
    source = policy or {}
    allowed_tokens = source.get("allowedTokens")
    allowed_spenders = source.get("allowedSpenders")
    return live_record_sha256_hex({
        "allowedTokens": [str(v).lower() for v in allowed_tokens] if isinstance(allowed_tokens, list) else None,
        "allowedSpenders": [str(v).lower() for v in allowed_spenders] if isinstance(allowed_spenders, list) else None,
        "maxTradeUsdCents": source.get("maxTradeUsdCents"),
        "maxDailyUsdCents": source.get("maxDailyUsdCents"),
        "maxGapBps": source.get("maxGapBps"),
        "maxOffhoursGapBps": source.get("maxOffhoursGapBps"),
        "maxFeedAgeSec": source.get("maxFeedAgeSec", 900) if source.get("maxFeedAgeSec") is not None else 900,
        "holdOnPendingCorporateAction": source.get("holdOnPendingCorporateAction", True) if source.get("holdOnPendingCorporateAction") is not None else True,
        "holdOnMissingFeed": source.get("holdOnMissingFeed", True) if source.get("holdOnMissingFeed") is not None else True,
    })


def compute_state_hash(state: Dict[str, Any]) -> str:
    return live_record_sha256_hex({
        "token": str(state.get("address", "")).lower(),
        "uiMultiplier": state.get("uiMultiplier"),
        "pendingMultiplier": state.get("pendingMultiplier"),
        "pendingEffectiveAt": state.get("pendingEffectiveAt"),
        "pausedFeatures": sorted(state.get("pausedFeatures") or []),
        "oraclePaused": state.get("oraclePaused"),
        "policyIds": sorted(str(v).lower() for v in (state.get("policyIds") or [])),
    })


def verify_permit(permit: Any, keys: Any, now: Optional[int] = None) -> Dict[str, Any]:
    now = int(time.time()) if now is None else now
    reasons, obj, key_id, schema = _verify_signed(permit, TRADE_PERMIT_SCHEMA, keys)
    if obj is None or schema != TRADE_PERMIT_SCHEMA:
        return {"valid": False, "reasons": reasons, "schema": schema, "keyId": key_id}
    reasons = list(reasons) + _field_set_reasons(obj, _PERMIT_FIELDS, ("category",))
    if obj.get("category") is not None and obj.get("category") != "predictions":
        reasons.append("category_malformed")
    if not isinstance(obj.get("permitId"), str) or not re.fullmatch(r"pmt_[0-9a-f]{24}", obj.get("permitId", "")):
        reasons.append("permit_id_malformed")
    if obj.get("chainId") != LIVE_RECORD_CHAIN_ID:
        reasons.append("chain_id_malformed")
    if not _is_lower_address(obj.get("wallet")):
        reasons.append("wallet_malformed")
    rid = obj.get("recordId")
    if rid is not None and (not isinstance(rid, str) or not re.fullmatch(r"rec_[0-9a-f]{24}", rid)):
        reasons.append("record_id_malformed")
    if not _is_hex64(obj.get("intentHash")):
        reasons.append("intent_hash_malformed")
    if not _is_hex64(obj.get("policyHash")):
        reasons.append("policy_hash_malformed")
    if not _is_hex64(obj.get("stateHash")):
        reasons.append("state_hash_malformed")
    if not _is_int(obj.get("stateBlock")) or obj["stateBlock"] < 0:
        reasons.append("state_block_malformed")
    if obj.get("decision") not in ("allow", "hold", "unknown"):
        reasons.append("decision_malformed")
    reasons += _reason_list_reasons(obj.get("reasons"))
    if obj.get("mode") not in ("shadow", "enforce"):
        reasons.append("mode_malformed")
    if not _is_int(obj.get("issuedAt")) or not _is_int(obj.get("expiresAt")) or obj["issuedAt"] <= 0 or obj["expiresAt"] <= 0:
        reasons.append("timestamps_malformed")
    elif obj["expiresAt"] <= obj["issuedAt"] or obj["expiresAt"] - obj["issuedAt"] > LIVE_RECORD_PERMIT_TTL_SECONDS:
        reasons.append("expiry_malformed")
    if _is_int(obj.get("expiresAt")) and obj["expiresAt"] <= now:
        reasons.append("EXPIRED")
    return _finalize(reasons, schema, key_id)


def verify_execution(execution: Any, keys: Any) -> Dict[str, Any]:
    reasons, obj, key_id, schema = _verify_signed(execution, TRADE_EXECUTION_SCHEMA, keys)
    if obj is None or schema != TRADE_EXECUTION_SCHEMA:
        return {"valid": False, "reasons": reasons, "schema": schema, "keyId": key_id}
    reasons = list(reasons) + _field_set_reasons(obj, _EXECUTION_FIELDS)
    if not isinstance(obj.get("permitId"), str) or not re.fullmatch(r"pmt_[0-9a-f]{24}", obj.get("permitId", "")):
        reasons.append("permit_id_malformed")
    if not _is_tx_hash(obj.get("txHash")):
        reasons.append("tx_hash_malformed")
    if not _is_int(obj.get("block")) or obj["block"] < 0:
        reasons.append("block_malformed")
    if obj.get("result") not in ("matched", "mismatched", "late", "failed"):
        reasons.append("result_malformed")
    reasons += _reason_list_reasons(obj.get("reasons"))
    return _finalize(reasons, schema, key_id)


# ----------------------------------------------------------------------
# Ledger root and metrics
# ----------------------------------------------------------------------

def _gcd(a: int, b: int) -> int:
    x, y = abs(a), abs(b)
    while y:
        x, y = y, x % y
    return abs(x) or 1


def _reduce(num: int, den: int) -> Tuple[int, int]:
    if den < 0:
        num, den = -num, -den
    factor = _gcd(num, den)
    return num // factor, den // factor


def _add(a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    return _reduce(a[0] * b[1] + b[0] * a[1], a[1] * b[1])


def _sub(a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    return _reduce(a[0] * b[1] - b[0] * a[1], a[1] * b[1])


def _div(a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    if b[0] == 0:
        return 0, 1
    return _reduce(a[0] * b[1], a[1] * b[0])


def _round_div(num: int, den: int) -> int:
    if den == 0:
        return 0
    negative = (num < 0) != (den < 0)
    n, d = abs(num), abs(den)
    q = (n * 2 + d) // (d * 2)
    return -q if negative else q


def _to_bps(ratio: Tuple[int, int]) -> int:
    value = _round_div(ratio[0] * 10000, ratio[1])
    limit = 2_000_000_000
    return max(-limit, min(limit, value))


def _median_int(values: List[int]) -> Optional[int]:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return int(round((ordered[mid - 1] + ordered[mid]) / 2))


def sort_ledger(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(rows, key=lambda row: (row["block"], row["logIndex"], row["time"], str(row["kind"])))


def _ledger_row_ok(row: Any) -> bool:
    if not _is_record(row):
        return False
    if row.get("kind") not in ("fill", "deposit", "withdrawal", "x402", "fee"):
        return False
    tx = row.get("txHash")
    if not isinstance(tx, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx):
        return False
    for key in ("logIndex", "block", "time"):
        if not _is_int(row.get(key)) or row[key] < 0:
            return False
    for key in ("valueUsdCents", "feeUsdCents"):
        if not _is_int(row.get(key)):
            return False
    if not _is_int(row.get("portfolioValueUsdCents")) or row["portfolioValueUsdCents"] < 0:
        return False
    if row.get("execCostBps") is not None and not _is_int(row.get("execCostBps")):
        return False
    return all(isinstance(row.get(key), bool) for key in ("offhours", "excluded", "permitMatched"))


def compute_ledger_root(rows: Sequence[Dict[str, Any]]) -> str:
    canonical_rows = []
    for row in sort_ledger(rows):
        canonical_rows.append({
            "kind": row["kind"],
            "txHash": row["txHash"].lower(),
            "logIndex": row["logIndex"],
            "block": row["block"],
            "time": row["time"],
            "sellToken": row.get("sellToken").lower() if row.get("sellToken") else None,
            "buyToken": row.get("buyToken").lower() if row.get("buyToken") else None,
            "sellAmountRaw": row.get("sellAmountRaw"),
            "buyAmountRaw": row.get("buyAmountRaw"),
            "valueUsdCents": row["valueUsdCents"],
            "portfolioValueUsdCents": row["portfolioValueUsdCents"],
            "feeUsdCents": row["feeUsdCents"],
            "execCostBps": row.get("execCostBps"),
            "offhours": row["offhours"],
            "excluded": row["excluded"],
            "permitMatched": row["permitMatched"],
            "refPriceMicros": row.get("refPriceMicros"),
            "fillPriceMicros": row.get("fillPriceMicros"),
        })
    return live_record_sha256_hex(canonical_rows)


def verify_ledger_root(ledger: Any, expected_root: Optional[str] = None) -> Dict[str, Any]:
    rows = ledger
    expected = expected_root if isinstance(expected_root, str) else None
    if isinstance(ledger, dict):
        rows = ledger.get("rows")
        if expected is None and isinstance(ledger.get("ledgerRoot"), str):
            expected = ledger["ledgerRoot"]
    if not isinstance(rows, list) or len(rows) > 100000 or any(not _ledger_row_ok(row) for row in rows):
        return {"valid": False, "reasons": ["ledger_malformed"], "ledgerRoot": None, "expected": expected}
    root = compute_ledger_root(rows)
    if expected is None:
        return {"valid": False, "reasons": ["ledger_root_missing"], "ledgerRoot": root, "expected": None}
    if not _is_hex64(expected):
        return {"valid": False, "reasons": ["ledger_root_malformed"], "ledgerRoot": root, "expected": expected}
    if root != expected:
        return {"valid": False, "reasons": ["ledger_root_mismatch"], "ledgerRoot": root, "expected": expected}
    return {"valid": True, "reasons": [], "ledgerRoot": root, "expected": expected}


def compute_time_weighted_return(rows: Sequence[Dict[str, Any]], start_value_usd_cents: int) -> Dict[str, int]:
    ordered = [row for row in sort_ledger(rows) if not row["excluded"] and (row["kind"] != "fee" or row["valueUsdCents"] > 0)]
    units = (1, 1)
    nav: Optional[Tuple[int, int]] = None
    start_nav: Optional[Tuple[int, int]] = None
    peak: Optional[Tuple[int, int]] = None
    max_drawdown = 0
    if start_value_usd_cents > 0:
        nav = (start_value_usd_cents, 1)
        start_nav = nav
        peak = nav
    for row in ordered:
        if row["kind"] == "deposit":
            flow = row["valueUsdCents"]
        elif row["kind"] == "withdrawal":
            flow = -row["valueUsdCents"]
        else:
            flow = 0
        value = row["portfolioValueUsdCents"]
        if value < 0:
            continue
        if nav is None or start_nav is None:
            if value <= 0:
                continue
            nav = (value, 1)
            start_nav = nav
            peak = nav
            units = (1, 1)
            continue
        if flow != 0:
            flow_units = _div((flow, 1), nav)
            next_units = _add(units, flow_units)
            if next_units[0] > 0:
                units = next_units
        next_nav = nav if units[0] == 0 else _div((value, 1), units)
        nav = next_nav
        if peak is None or nav[0] * peak[1] > peak[0] * nav[1]:
            peak = nav
        if peak is not None and nav[0] * peak[1] < peak[0] * nav[1]:
            drawdown = _div(_sub(peak, nav), peak)
            bps = _to_bps(drawdown)
            if bps > max_drawdown:
                max_drawdown = bps
    return_bps = _to_bps(_div(_sub(nav, start_nav), start_nav)) if start_nav and nav and start_nav[0] > 0 else 0
    return {"returnBps": return_bps, "maxDrawdownBps": max_drawdown}


def recompute_metrics(
    ledger: Any,
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    options = options or {}
    rows = ledger if isinstance(ledger, list) else (ledger.get("rows") if isinstance(ledger, dict) else None)
    if not isinstance(rows, list) or len(rows) > 100000 or any(not _ledger_row_ok(row) for row in rows):
        raise TypeError("ledger must be a list of valid ledger rows.")
    start_value = options.get("startValueUsdCents", 0)
    if not _is_int(start_value) or start_value < 0:
        raise TypeError("startValueUsdCents must be a non-negative safe integer.")
    permits = options.get("permits") or {"issued": 0, "matched": 0, "mismatched": 0}
    if not isinstance(permits, dict) or any(not _is_int(permits.get(key)) for key in ("issued", "matched", "mismatched")):
        raise TypeError("permits must contain integer issued, matched and mismatched counts.")
    ordered = sort_ledger(rows)
    fills = [row for row in ordered if row["kind"] == "fill"]
    included = [row for row in fills if not row["excluded"]]
    volume = sum(max(0, int(row["valueUsdCents"])) for row in included)
    fees = sum(max(0, int(row["feeUsdCents"])) for row in included)
    x402 = sum(max(0, int(row["valueUsdCents"])) for row in ordered if row["kind"] == "x402")
    deposits = sum(int(row["valueUsdCents"]) for row in ordered if row["kind"] == "deposit")
    withdrawals = sum(int(row["valueUsdCents"]) for row in ordered if row["kind"] == "withdrawal")
    last_value = ordered[-1]["portfolioValueUsdCents"] if ordered else start_value
    net_pnl = last_value - start_value - deposits + withdrawals
    twr = compute_time_weighted_return(ordered, start_value)
    exec_costs = [row["execCostBps"] for row in included if row.get("execCostBps") is not None]
    offhours = [row for row in included if row["offhours"]]
    offhours_costs = [row["execCostBps"] for row in offhours if row.get("execCostBps") is not None]
    excluded = len(fills) - len(included)
    coverage = 10000 if not fills else int(round(len(included) * 10000 / len(fills)))
    benchmark_return = None
    benchmark = options.get("benchmark")
    if isinstance(benchmark, dict) and benchmark.get("startPriceMicros") and benchmark.get("endPriceMicros"):
        try:
            start = int(benchmark["startPriceMicros"])
            end = int(benchmark["endPriceMicros"])
            if start > 0:
                benchmark_return = _to_bps(_div((end - start, 1), (start, 1)))
        except Exception:
            benchmark_return = None
    return {
        "fills": len(included),
        "volumeUsdCents": volume,
        "netPnlUsdCents": net_pnl,
        "returnBps": twr["returnBps"],
        "maxDrawdownBps": twr["maxDrawdownBps"],
        "benchmarkReturnBps": benchmark_return,
        "feesUsdCents": fees,
        "x402SpendUsdCents": x402,
        "medianExecCostBps": _median_int(exec_costs),
        "offhoursFills": len(offhours),
        "offhoursMedianCostBps": _median_int(offhours_costs),
        "permitsIssued": max(0, int(permits["issued"])),
        "permitsMatched": max(0, int(permits["matched"])),
        "permitsMismatched": max(0, int(permits["mismatched"])),
        "fillsWithoutPermit": sum(1 for row in included if not row["permitMatched"]),
        "coverageBps": coverage,
        "excludedFills": excluded,
    }


def evaluate_record(statement: Any, requirements: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(statement, dict) or not isinstance(statement.get("metrics"), dict):
        raise TypeError("statement with metrics is required.")
    if not isinstance(requirements, dict):
        raise TypeError("requirements object is required.")
    if _metrics_value_reasons(statement["metrics"]):
        raise TypeError("statement metrics are not valid.")
    metrics = statement["metrics"]
    names = (
        "minDays", "recordStartTime", "minFills", "minCoverageBps", "maxDrawdownBps",
        "maxMedianExecCostBps", "maxPermitMismatches", "maxFillsWithoutPermit", "maxExcludedFills",
    )
    for name in names:
        value = requirements.get(name)
        if value is None:
            continue
        if not _is_int(value) or value < 0:
            raise TypeError(f"{name} must be a non-negative safe integer.")
    reasons: List[str] = []
    age_days = None
    if requirements.get("minDays") is not None:
        start = requirements.get("recordStartTime")
        as_of = statement.get("asOf")
        if not _is_int(start) or not _is_int(as_of) or as_of < start:
            reasons.append("MIN_DAYS")
        else:
            age_days = (as_of - start) // 86400
            if age_days < requirements["minDays"]:
                reasons.append("MIN_DAYS")
    if requirements.get("minFills") is not None and metrics["fills"] < requirements["minFills"]:
        reasons.append("MIN_FILLS")
    if requirements.get("minCoverageBps") is not None and metrics["coverageBps"] < requirements["minCoverageBps"]:
        reasons.append("MIN_COVERAGE")
    if requirements.get("maxDrawdownBps") is not None and metrics["maxDrawdownBps"] > requirements["maxDrawdownBps"]:
        reasons.append("MAX_DRAWDOWN")
    if requirements.get("maxMedianExecCostBps") is not None:
        if metrics["medianExecCostBps"] is None:
            reasons.append("EXEC_COST_MISSING")
        elif metrics["medianExecCostBps"] > requirements["maxMedianExecCostBps"]:
            reasons.append("MAX_EXEC_COST")
    if requirements.get("maxPermitMismatches") is not None and metrics["permitsMismatched"] > requirements["maxPermitMismatches"]:
        reasons.append("PERMIT_MISMATCHES")
    if requirements.get("maxFillsWithoutPermit") is not None and metrics["fillsWithoutPermit"] > requirements["maxFillsWithoutPermit"]:
        reasons.append("FILLS_WITHOUT_PERMIT")
    if requirements.get("maxExcludedFills") is not None and metrics["excludedFills"] > requirements["maxExcludedFills"]:
        reasons.append("EXCLUDED_FILLS")
    return {"pass": len(reasons) == 0, "reasons": reasons, "metrics": metrics, "ageDays": age_days}


# ----------------------------------------------------------------------
# Client
# ----------------------------------------------------------------------

class LiveRecordApiError(Exception):
    def __init__(self, message: str, status: int, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


_PAID_COSTS = {"permits": 5000, "batch": 250000}


def _default_fetch(method: str, url: str, headers: Dict[str, str], body: Optional[str], timeout: float) -> Tuple[int, str]:
    import httpx  # existing dependency

    response = httpx.request(method, url, headers=headers, content=body, timeout=timeout)
    return response.status_code, response.text


class LiveRecordClient:
    """Typed methods for every Live Record route."""

    def __init__(
        self,
        base_url: str = LIVE_RECORD_HOST,
        *,
        fetch: Optional[Callable[[str, str, Dict[str, str], Optional[str], float], Tuple[int, str]]] = None,
        integrator: Optional[str] = None,
        timeout: float = 8.0,
        max_retries: int = 2,
        retry_delay: float = 0.15,
        paid_fetch: Optional[Callable[[str, Dict[str, str], Optional[str]], Tuple[int, str]]] = None,
        spend_limit_atomic: Optional[Any] = None,
    ) -> None:
        if not isinstance(base_url, str) or not re.match(r"^https://[^\s/]+", base_url.strip()):
            raise ValueError("base_url must be an https URL.")
        self.base_url = base_url.strip().rstrip("/")
        self._fetch = fetch or _default_fetch
        if integrator is not None and not isinstance(integrator, str):
            raise TypeError("integrator must be a string.")
        self.integrator = integrator
        if not isinstance(timeout, (int, float)) or timeout <= 0 or timeout > 120000:
            raise ValueError("timeout must be 1 to 120000 seconds.")
        self.timeout = float(timeout)
        if not isinstance(max_retries, int) or max_retries < 0 or max_retries > 5:
            raise ValueError("max_retries must be 0 to 5.")
        self.max_retries = max_retries
        self.retry_delay = float(retry_delay)
        self._paid_fetch = paid_fetch
        if spend_limit_atomic is None:
            self._spend_limit: Optional[int] = None
        else:
            if isinstance(spend_limit_atomic, int) and not isinstance(spend_limit_atomic, bool) and spend_limit_atomic >= 0:
                self._spend_limit = spend_limit_atomic
            elif isinstance(spend_limit_atomic, str) and re.fullmatch(r"\d{1,78}", spend_limit_atomic):
                self._spend_limit = int(spend_limit_atomic)
            else:
                raise ValueError("spend_limit_atomic must be a non-negative integer or decimal string.")
        self.spent_atomic = 0

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {"accept": "application/json"}
        if isinstance(self.integrator, str) and self.integrator.strip():
            value = self.integrator.strip()
            if re.fullmatch(r"[\x20-\x7e]{1,128}", value):
                headers["X-Valid8-Integrator"] = value
        if extra:
            headers.update(extra)
        return headers

    def _request(self, method: str, path: str, *, query: Optional[Dict[str, Any]] = None, body: Optional[Dict[str, Any]] = None, paid: Optional[str] = None) -> Dict[str, Any]:
        url = self.base_url + path
        if query:
            pairs = []
            for key, value in query.items():
                if value is None or value == "":
                    continue
                if isinstance(value, float) and not math.isfinite(value):
                    raise ValueError(f"{key} must be finite.")
                pairs.append(f"{key}={value}")
            if pairs:
                url += ("&" if "?" in url else "?") + "&".join(pairs)
        payload = json.dumps(body, separators=(",", ":")) if body is not None else None
        headers = self._headers({"content-type": "application/json"} if body is not None else None)
        cost = 0
        if paid is not None:
            cost = _PAID_COSTS[paid]
            if self._spend_limit is not None and self.spent_atomic + cost > self._spend_limit:
                raise LiveRecordApiError("Client spend limit would be exceeded.", 402, "SPEND_LIMIT")
        retries = self.max_retries if method == "GET" else 0
        last_error: Optional[Exception] = None
        for attempt in range(retries + 1):
            try:
                if paid is not None and self._paid_fetch is not None:
                    status, text = self._paid_fetch(method, url, headers, payload)
                else:
                    status, text = self._fetch(method, url, headers, payload, self.timeout)
                if status >= 500 and attempt < retries:
                    time.sleep(self.retry_delay * (attempt + 1))
                    continue
                try:
                    parsed = json.loads(text) if text else None
                except Exception:
                    raise LiveRecordApiError("Response was not valid JSON.", status, None)
                if status < 200 or status >= 300:
                    record = parsed if isinstance(parsed, dict) else {}
                    code = record.get("code") if isinstance(record.get("code"), str) else (record.get("error") if isinstance(record.get("error"), str) else None)
                    message = record.get("message") if isinstance(record.get("message"), str) else f"Live Record API returned HTTP {status}."
                    raise LiveRecordApiError(message, status, code)
                if not isinstance(parsed, dict):
                    raise LiveRecordApiError("Response was not a JSON object.", status, None)
                if paid is not None:
                    self.spent_atomic += cost
                return parsed
            except LiveRecordApiError as error:
                if error.status < 500:
                    raise
                last_error = error
                if attempt < retries:
                    time.sleep(self.retry_delay * (attempt + 1))
                    continue
                raise
            except Exception as error:
                last_error = error
                if attempt < retries:
                    time.sleep(self.retry_delay * (attempt + 1))
                    continue
                raise
        raise LiveRecordApiError(str(last_error) if last_error else "Live Record request failed.", 0, None)

    def get_discovery(self) -> Dict[str, Any]:
        return self._request("GET", LIVE_RECORD_ROUTES["discovery"])

    def get_verification_keys(self) -> List[Dict[str, str]]:
        discovery = self.get_discovery()
        signing = discovery.get("signing") if isinstance(discovery.get("signing"), dict) else {}
        keys = signing.get("keys") if isinstance(signing.get("keys"), list) else []
        out: List[Dict[str, str]] = []
        for item in keys:
            if isinstance(item, dict) and isinstance(item.get("keyId"), str) and isinstance(item.get("publicKeyBase64Url"), str):
                out.append({"keyId": item["keyId"], "publicKey": item["publicKeyBase64Url"]})
        return out

    def create_challenge(self, body: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", LIVE_RECORD_ROUTES["challenge"], body=body)

    def register_record(self, body: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", LIVE_RECORD_ROUTES["records"], body=body)

    def list_records(self, **query: Any) -> Dict[str, Any]:
        body = self._request("GET", LIVE_RECORD_ROUTES["records"], query=query)
        body["records"] = body.get("records") if isinstance(body.get("records"), list) else []
        body["nextCursor"] = body.get("nextCursor") if isinstance(body.get("nextCursor"), str) else None
        return body

    def list_tokenized_stocks(self, **query: Any) -> Dict[str, Any]:
        return self.list_records(track="stocks", **query)

    def get_vault_deposit_flows(self, record_id: str, cursor: Optional[str] = None, limit: Optional[int] = None) -> Dict[str, Any]:
        body = self.get_ledger(record_id, cursor=cursor, limit=limit)
        body["rows"] = filter_vault_deposit_flows(body["rows"])
        return body

    def request_prediction_permit(self, body: Dict[str, Any]) -> Dict[str, Any]:
        request = dict(body)
        request["category"] = "predictions"
        return self.create_trade_permit(request)

    def get_record(self, record_id: str) -> Dict[str, Any]:
        _assert_record_id(record_id)
        return self._request("GET", f"/api/v1/records/{record_id}")

    def get_record_by_wallet(self, wallet: str) -> Dict[str, Any]:
        if not isinstance(wallet, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", wallet):
            raise ValueError("wallet must be an address.")
        return self._request("GET", f"/api/v1/records/by-wallet/{wallet.lower()}")

    def close_record(self, record_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        _assert_record_id(record_id)
        return self._request("POST", f"/api/v1/records/{record_id}/close", body=body)

    def list_statements(self, record_id: str, cursor: Optional[str] = None, limit: Optional[int] = None) -> Dict[str, Any]:
        _assert_record_id(record_id)
        body = self._request("GET", f"/api/v1/records/{record_id}/statements", query={"cursor": cursor, "limit": limit})
        body["statements"] = body.get("statements") if isinstance(body.get("statements"), list) else []
        body["nextCursor"] = body.get("nextCursor") if isinstance(body.get("nextCursor"), str) else None
        return body

    def get_ledger(self, record_id: str, cursor: Optional[str] = None, limit: Optional[int] = None) -> Dict[str, Any]:
        _assert_record_id(record_id)
        body = self._request("GET", f"/api/v1/records/{record_id}/ledger", query={"cursor": cursor, "limit": limit})
        body["rows"] = body.get("rows") if isinstance(body.get("rows"), list) else []
        body["nextCursor"] = body.get("nextCursor") if isinstance(body.get("nextCursor"), str) else None
        return body

    def verify(self, body: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", LIVE_RECORD_ROUTES["verify"], body=body)

    def list_stocks(self) -> Dict[str, Any]:
        return self._request("GET", LIVE_RECORD_ROUTES["stocks"])

    def get_stock(self, address: str) -> Dict[str, Any]:
        if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise ValueError("address must be an address.")
        return self._request("GET", f"/api/v1/stocks/{address.lower()}")

    def get_offhours(self, address: Optional[str] = None, window: Optional[str] = None) -> Dict[str, Any]:
        return self._request("GET", LIVE_RECORD_ROUTES["offhours"], query={"address": address, "window": window})

    def create_trade_permit(self, body: Dict[str, Any]) -> Dict[str, Any]:
        response = self._request("POST", LIVE_RECORD_ROUTES["permits"], body=body, paid="permits")
        if not isinstance(response.get("permit"), dict):
            raise LiveRecordApiError("Permit response was malformed.", 200, None)
        return response["permit"]

    def submit_execution(self, permit_id: str, tx_hash: str) -> Dict[str, Any]:
        if not isinstance(permit_id, str) or not re.fullmatch(r"pmt_[0-9a-f]{24}", permit_id):
            raise ValueError("permit_id must be a permit id.")
        if not isinstance(tx_hash, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
            raise ValueError("tx_hash must be a transaction hash.")
        response = self._request("POST", f"/api/v1/trade-permits/{permit_id}/execution", body={"txHash": tx_hash.lower()})
        if not isinstance(response.get("execution"), dict):
            raise LiveRecordApiError("Execution response was malformed.", 200, None)
        return response["execution"]

    def batch_records(self, body: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", LIVE_RECORD_ROUTES["batch"], body=body, paid="batch")

    def iterate_records(self, **query: Any) -> Iterator[Any]:
        cursor = None
        seen = set()
        for _page in range(1000):
            params = dict(query)
            if cursor:
                params["cursor"] = cursor
            result = self.list_records(**params)
            for item in result["records"]:
                yield item
            nxt = result["nextCursor"]
            if not nxt or nxt in seen:
                return
            seen.add(nxt)
            cursor = nxt
        raise LiveRecordApiError("Pagination limit reached.", 200, "PAGINATION_LIMIT")

    def iterate_statements(self, record_id: str, limit: Optional[int] = None) -> Iterator[Any]:
        cursor = None
        seen = set()
        for _page in range(1000):
            result = self.list_statements(record_id, cursor=cursor, limit=limit)
            for item in result["statements"]:
                yield item
            nxt = result["nextCursor"]
            if not nxt or nxt in seen:
                return
            seen.add(nxt)
            cursor = nxt
        raise LiveRecordApiError("Pagination limit reached.", 200, "PAGINATION_LIMIT")

    def iterate_ledger(self, record_id: str, limit: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        cursor = None
        seen = set()
        for _page in range(1000):
            result = self.get_ledger(record_id, cursor=cursor, limit=limit)
            for row in result["rows"]:
                yield row
            nxt = result["nextCursor"]
            if not nxt or nxt in seen:
                return
            seen.add(nxt)
            cursor = nxt
        raise LiveRecordApiError("Pagination limit reached.", 200, "PAGINATION_LIMIT")


def _assert_record_id(value: Any) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"rec_[0-9a-f]{24}", value):
        raise ValueError("recordId must be a record id.")


# ----------------------------------------------------------------------
# Signer guard
# ----------------------------------------------------------------------

class TradePermitGuardError(Exception):
    def __init__(self, code: str, message: str, permit: Optional[Dict[str, Any]] = None, reasons: Optional[List[str]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.permits_signed = False
        self.permit = permit
        self.reasons = reasons or []


def append_builder_code(calldata: str) -> str:
    """Append the ERC-8021 Builder Code suffix once to raw calldata or userOp.callData.

    Idempotent. Do not combine with viem dataSuffix on the same transaction:
    viem >= 2.45.0 appends dataSuffix itself, so viem signers pass raw data and
    dataSuffix only.
    """
    if not isinstance(calldata, str) or not re.fullmatch(r"0x[0-9a-fA-F]*", calldata):
        raise TypeError("calldata must be hex.")
    suffix = HIRE_BUILDER_CODE_DATA_SUFFIX[2:].lower()
    if calldata.lower().endswith(suffix):
        return calldata
    return calldata + suffix


def count_builder_code_suffix(calldata: Any) -> int:
    if not isinstance(calldata, str) or not re.fullmatch(r"0x[0-9a-fA-F]*", calldata):
        return 0
    lower = calldata.lower()[2:]
    suffix = HIRE_BUILDER_CODE_DATA_SUFFIX[2:].lower()
    count = 0
    start = 0
    while True:
        at = lower.find(suffix, start)
        if at < 0:
            break
        count += 1
        start = at + len(suffix)
    return count


LIVE_RECORD_VIEW_QUERIES = {
    "tokenizedStocks": {"track": "stocks"},
    "predictions": {"category": "predictions"},
    "vaultDeposits": {"ledgerKinds": ["deposit", "withdrawal"]},
}


def is_tokenized_stocks_record(record: Any) -> bool:
    return isinstance(record, dict) and record.get("track") == "stocks"


def is_vault_deposit_ledger_row(row: Any) -> bool:
    return isinstance(row, dict) and row.get("kind") in ("deposit", "withdrawal")


def is_prediction_permit(permit: Any) -> bool:
    return isinstance(permit, dict) and permit.get("category") == "predictions"


def filter_tokenized_stocks_records(records: Iterable[Any]) -> List[Any]:
    return [record for record in records if is_tokenized_stocks_record(record)]


def filter_vault_deposit_flows(rows: Iterable[Any]) -> List[Any]:
    return [row for row in rows if is_vault_deposit_ledger_row(row)]


def filter_prediction_permits(permits: Iterable[Any]) -> List[Any]:
    return [permit for permit in permits if is_prediction_permit(permit)]


def summarize_prediction_outcomes(permits: Iterable[Any], executions: Iterable[Any] = ()) -> List[Dict[str, Any]]:
    by_permit = {}
    for execution in executions:
        if isinstance(execution, dict) and isinstance(execution.get("permitId"), str):
            by_permit[execution["permitId"]] = execution
    out: List[Dict[str, Any]] = []
    for permit in filter_prediction_permits(permits):
        execution = by_permit.get(permit.get("permitId"))
        out.append({
            "permitId": permit.get("permitId") if isinstance(permit.get("permitId"), str) else None,
            "decision": permit.get("decision"),
            "result": execution.get("result") if execution else None,
            "reasons": (execution.get("reasons") if execution else permit.get("reasons")) or [],
        })
    return out


def _validate_permit_request(request: Any) -> Dict[str, Any]:
    if not isinstance(request, dict):
        raise TypeError("request object is required.")
    for key in ("wallet", "sellToken", "buyToken", "spender", "recipient"):
        if not _is_lower_address(request.get(key)):
            raise TypeError(f"{key} must be a lowercase address.")
    if request["sellToken"] == request["buyToken"]:
        raise TypeError("sellToken and buyToken must differ.")
    if not _is_decimal_uint(request.get("sellAmountRaw")) or request["sellAmountRaw"] == "0":
        raise TypeError("sellAmountRaw must be a positive decimal integer string.")
    if not _is_decimal_uint(request.get("minBuyAmountRaw")) or request["minBuyAmountRaw"] == "0":
        raise TypeError("minBuyAmountRaw must be a positive decimal integer string.")
    if request.get("mode") not in ("shadow", "enforce"):
        raise TypeError("mode must be shadow or enforce.")
    rid = request.get("recordId")
    if rid is not None and (not isinstance(rid, str) or not re.fullmatch(r"rec_[0-9a-f]{24}", rid)):
        raise TypeError("recordId must be a record id.")
    if request.get("category") is not None and request.get("category") != "predictions":
        raise TypeError("category must be predictions when present.")
    return request


def _extract_tx_hash(result: Any) -> Optional[str]:
    if isinstance(result, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", result):
        return result.lower()
    if isinstance(result, dict):
        for key in ("txHash", "hash", "transactionHash"):
            value = result.get(key)
            if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", value):
                return value.lower()
    return None


def with_trade_permit(sign: Callable[[Dict[str, Any]], Any], options: Dict[str, Any]) -> Dict[str, Any]:
    """Request, verify and guard a trade permit around one signing call."""
    if not callable(sign):
        raise TypeError("sign must be callable.")
    if not isinstance(options, dict):
        raise TypeError("options object is required.")
    client = options.get("client")
    if not isinstance(client, LiveRecordClient):
        raise TypeError("client must be a LiveRecordClient.")
    request = _validate_permit_request(options.get("request"))
    keys = options.get("keys")
    if not isinstance(keys, (list, tuple)) or not keys:
        raise TypeError("keys must be a non-empty list of verification keys.")
    now = options.get("now")
    if now is None:
        now = int(time.time())
    if not _is_int(now) or now <= 0:
        raise TypeError("now must be a positive integer unix time.")
    mode = request["mode"]
    report: Dict[str, Any] = {
        "stage": "request", "mode": mode, "signed": False, "decision": None,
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

    def refuse(code: str, message: str, permit: Optional[Dict[str, Any]] = None, reasons: Optional[List[str]] = None) -> None:
        emit(error=code, reasons=reasons or [])
        raise TradePermitGuardError(code, message, permit, reasons or [])

    try:
        permit = client.create_trade_permit(request)
        emit(stage="verify", permitId=permit.get("permitId"))
    except Exception as error:
        if mode == "enforce":
            refuse("NETWORK_ERROR", f"Permit request failed: {error}", None, ["NETWORK_ERROR"])
        context = {
            "permit": {"permitId": "", "decision": "unknown"},
            "request": request,
            "intentHash": compute_intent_hash(request),
            "mode": mode,
            "decision": "unknown",
            "reasons": [],
            "verified": False,
            "dataSuffix": HIRE_BUILDER_CODE_DATA_SUFFIX,
            "appendBuilderCode": append_builder_code,
            **(options.get("metadata") or {}),
        }
        result = sign(context)
        tx_hash = _extract_tx_hash(result)
        emit(stage="sign", signed=True, decision="unknown", reasons=["NETWORK_ERROR"], txHash=tx_hash)
        return {"signed": True, "result": result, "permit": None, "report": report}

    verified = verify_permit(permit, keys, now)
    reasons = list(verified["reasons"])
    if not verified["valid"]:
        emit(stage="verify", decision=permit.get("decision"), reasons=reasons)
        if mode == "enforce":
            refuse("VERIFICATION_FAILED", f"Permit verification failed: {', '.join(reasons)}.", permit, reasons)
    expected_intent = compute_intent_hash({
        "chainId": permit.get("chainId"),
        "wallet": request["wallet"], "sellToken": request["sellToken"], "buyToken": request["buyToken"],
        "sellAmountRaw": request["sellAmountRaw"], "minBuyAmountRaw": request["minBuyAmountRaw"],
        "spender": request["spender"], "recipient": request["recipient"],
    })
    if permit.get("intentHash") != expected_intent:
        reasons.append("INTENT_MISMATCH")
    if permit.get("wallet") != request["wallet"].lower():
        reasons.append("WALLET_MISMATCH")
    if _is_int(permit.get("expiresAt")) and permit["expiresAt"] <= now:
        reasons.append("EXPIRED")
    if _is_int(permit.get("issuedAt")) and permit["issuedAt"] > now + 30:
        reasons.append("EXPIRED")
    if permit.get("recordId") is not None and request.get("recordId") is not None and permit.get("recordId") != request.get("recordId"):
        reasons.append("RECORD_MISMATCH")
    state_reader = options.get("stateReader") or options.get("state_reader")
    if callable(state_reader):
        try:
            state = state_reader()
            state_hash = state if isinstance(state, str) else (compute_state_hash(state) if isinstance(state, dict) else None)
            if not state_hash or not _is_hex64(state_hash):
                reasons.append("STATE_UNAVAILABLE")
            elif state_hash != permit.get("stateHash"):
                reasons.append("STATE_CHANGED")
        except Exception:
            reasons.append("STATE_UNAVAILABLE")
    if reasons:
        emit(stage="verify", decision=permit.get("decision"), reasons=reasons)
        if mode == "enforce":
            if "STATE_CHANGED" in reasons or "STATE_UNAVAILABLE" in reasons:
                code = "STATE_CHANGED"
            elif "EXPIRED" in reasons:
                code = "EXPIRED"
            elif "INTENT_MISMATCH" in reasons:
                code = "INTENT_MISMATCH"
            elif "WALLET_MISMATCH" in reasons:
                code = "WALLET_MISMATCH"
            else:
                code = "VERIFICATION_FAILED"
            refuse(code, f"Permit checks failed: {', '.join(reasons)}.", permit, reasons)
    if permit.get("decision") != "allow":
        list_reasons = permit.get("reasons") or []
        emit(stage="decision", decision=permit.get("decision"), reasons=list_reasons)
        if mode == "enforce":
            decision = permit.get("decision")
            refuse("PERMIT_HOLD" if decision == "hold" else "PERMIT_UNKNOWN", f"Permit decision is {decision}: {', '.join(list_reasons) or 'no reason'}.", permit, list_reasons)

    context = {
        "permit": permit,
        "request": request,
        "intentHash": expected_intent,
        "mode": mode,
        "decision": permit.get("decision"),
        "reasons": permit.get("reasons") or [],
        "verified": bool(verified["valid"]),
        "dataSuffix": HIRE_BUILDER_CODE_DATA_SUFFIX,
        "appendBuilderCode": append_builder_code,
        **(options.get("metadata") or {}),
    }
    try:
        result = sign(context)
    except Exception:
        emit(stage="sign", decision=permit.get("decision"), reasons=reasons, error="SIGN_FAILED")
        raise
    tx_hash = _extract_tx_hash(result)
    emit(stage="sign", signed=True, decision=permit.get("decision"), reasons=reasons, txHash=tx_hash)
    submit = options.get("submitExecution", options.get("submit_execution", True))
    if tx_hash and permit.get("permitId") and submit is not False:
        def run() -> None:
            try:
                client.submit_execution(permit["permitId"], tx_hash)
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()
    return {"signed": True, "result": result, "permit": permit, "report": report}
