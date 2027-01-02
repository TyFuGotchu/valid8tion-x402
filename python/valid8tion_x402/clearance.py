"""Valid8 Pre-Settlement Clearance Receipt helpers: offline verification, issuance,
by-wallet lookup, anchor proofs, and Base Sepolia clearing compatibility.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, TypedDict

from .receipt_first import canonicalize_jcs
from .safe_url import SafeUrlError

try:  # pragma: no cover - dependency
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
except Exception:  # pragma: no cover
    Ed25519PublicKey = None  # type: ignore

CLEARANCE_NETWORK = "eip155:8453"
CLEARANCE_TESTNET_NETWORK = "eip155:84532"
CLEARANCE_SUPPORTED_NETWORKS = (CLEARANCE_NETWORK, CLEARANCE_TESTNET_NETWORK)
CLEARANCE_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
CLEARANCE_BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3DCF7e"
CLEARANCE_DEFAULT_TTL_SECONDS = 30
CLEARANCE_ALLOWED_TTL_SECONDS = (30, 300, 3600, 86400, 604800)
CLEARANCE_BY_WALLET_MAX_LIMIT = 100
CLEARANCE_BY_WALLET_DEFAULT_LIMIT = 20
CLEARANCE_BY_WALLET_ROLES = ("payer", "payTo", "both")
CLEARANCE_ISSUE_ROUTES = {"issue": "/api/x402/clearance/issue"}
CLEARANCE_BY_WALLET_ROUTE = "/api/x402/clearance/by-wallet"
DEFAULT_BASE_URL = "https://valid8tion.xyz"

_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ISSUANCE_ID = re.compile(r"^v8iss_[0-9a-f]{32}$")
_COMMERCE_ID = re.compile(r"^[A-Za-z0-9_.:-]+$")
_DECIMAL = re.compile(r"^(0|[1-9]\d{0,77})$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def is_supported_clearance_network(network: Any) -> bool:
    return isinstance(network, str) and network in CLEARANCE_SUPPORTED_NETWORKS


def is_allowed_clearance_ttl(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value in CLEARANCE_ALLOWED_TTL_SECONDS


def is_valid_clearance_issuance_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_ISSUANCE_ID.fullmatch(value))


def is_valid_commerce_payment_id(value: Any) -> bool:
    return isinstance(value, str) and 8 <= len(value) <= 160 and bool(_COMMERCE_ID.fullmatch(value))


def is_valid_whole_timestamp_ms(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and 0 <= value <= 2**53 - 1


def clearance_receipt_field_reasons(receipt: Any) -> List[str]:
    reasons: List[str] = []
    if not isinstance(receipt, dict):
        return ["receipt_malformed"]
    payment = receipt.get("payment") if isinstance(receipt.get("payment"), dict) else {}
    network = payment.get("network")
    if not is_supported_clearance_network(network):
        reasons.append("network_not_supported")
    if "issuanceId" in receipt and receipt.get("issuanceId") is not None:
        if not is_valid_clearance_issuance_id(receipt.get("issuanceId")):
            reasons.append("issuance_id_malformed")
    if "issuedAtMs" in receipt and receipt.get("issuedAtMs") is not None:
        value = receipt.get("issuedAtMs")
        if not is_valid_whole_timestamp_ms(value):
            reasons.append("issued_at_ms_malformed")
        else:
            issued_at = receipt.get("issuedAt")
            issued_ms = None
            if isinstance(issued_at, str):
                try:
                    from datetime import datetime, timezone

                    issued_ms = int(datetime.fromisoformat(issued_at.replace("Z", "+00:00")).timestamp() * 1000)
                except Exception:
                    issued_ms = None
            if issued_ms is None or abs(value - issued_ms) > 1000:
                reasons.append("issued_at_ms_mismatch")
    if "commercePaymentId" in receipt and receipt.get("commercePaymentId") is not None:
        if not is_valid_commerce_payment_id(receipt.get("commercePaymentId")):
            reasons.append("commerce_payment_id_malformed")
    return reasons


def _load_key(entry: Any) -> Any:
    try:
        if Ed25519PublicKey is None:
            return None
        if hasattr(entry, "verify"):
            return entry
        if isinstance(entry, bytes):
            raw = entry
        elif isinstance(entry, str):
            if entry.startswith("-----BEGIN"):
                return load_pem_public_key(entry.encode("utf-8"))
            trimmed = entry.strip()
            if re.fullmatch(r"[0-9a-fA-F]{64}", trimmed):
                raw = bytes.fromhex(trimmed)
            else:
                padded = trimmed + "=" * (-len(trimmed) % 4)
                raw = base64.urlsafe_b64decode(padded.replace("+", "-").replace("/", "_"))
        else:
            return None
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(raw)
        return load_pem_public_key(raw)
    except Exception:
        return None


# Unsigned settlement fields that may appear on a clearance verify response.
# They are excluded from the signed payload and the receipt hash.
_UNSIGNED_SETTLEMENT_FIELDS = ("settlementLink", "settlementNote")


class ClearanceSettlementLink(TypedDict):
    status: str
    txHash: Optional[str]
    blockNumber: Optional[int]
    settledAt: Optional[str]
    method: str


class ClearanceVerifySettlement(TypedDict, total=False):
    settlementLink: ClearanceSettlementLink
    settlementNote: str


def compute_clearance_receipt_hash(receipt: Dict[str, Any]) -> str:
    unsigned = {
        k: v
        for k, v in receipt.items()
        if k not in ("signature", "receiptHash", *_UNSIGNED_SETTLEMENT_FIELDS)
    }
    return "0x" + hashlib.sha256(canonicalize_jcs(unsigned).encode("utf-8")).hexdigest()


def verify_clearance_receipt(receipt: Any, public_keys: Iterable[Any]) -> Dict[str, Any]:
    if not isinstance(receipt, dict) or not receipt:
        return {"valid": False, "reason": "receipt_malformed", "keyId": None}
    signature = receipt.get("signature")
    key_id = signature.get("keyId") if isinstance(signature, dict) else None
    field_reasons = clearance_receipt_field_reasons(receipt)
    if field_reasons:
        return {"valid": False, "reason": field_reasons[0], "keyId": key_id}
    if not isinstance(signature, dict) or signature.get("algorithm") != "Ed25519" or not isinstance(signature.get("value"), str):
        return {"valid": False, "reason": "signature_missing", "keyId": key_id}
    keys = [key for key in (_load_key(entry) for entry in (public_keys or [])) if key is not None]
    if not keys:
        return {"valid": False, "reason": "signing_key_unavailable", "keyId": key_id}
    if isinstance(receipt.get("receiptHash"), str) and receipt["receiptHash"]:
        try:
            if compute_clearance_receipt_hash(receipt).lower() != receipt["receiptHash"].lower():
                return {"valid": False, "reason": "receipt_hash_mismatch", "keyId": key_id}
        except Exception:
            return {"valid": False, "reason": "receipt_hash_mismatch", "keyId": key_id}
    unsigned = {
        k: v for k, v in receipt.items() if k not in ("signature", *_UNSIGNED_SETTLEMENT_FIELDS)
    }
    try:
        payload = canonicalize_jcs(unsigned).encode("utf-8")
        sig = base64.urlsafe_b64decode((signature["value"] + "=" * (-len(signature["value"]) % 4)).encode("ascii"))
    except Exception:
        return {"valid": False, "reason": "signature_malformed", "keyId": key_id}
    for key in keys:
        try:
            key.verify(sig, payload)
            return {"valid": True, "reason": None, "keyId": key_id}
        except Exception:
            continue
    return {"valid": False, "reason": "signature_invalid", "keyId": key_id}


def _normalize_host(value: str) -> str:
    trimmed = (value or "").strip().lower()
    host = trimmed.split("://", 1)[1] if "://" in trimmed else trimmed
    host = host.split("/", 1)[0].rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except Exception:
        return host


def check_clearance_receipt_binding(receipt: Dict[str, Any], expected: Optional[Dict[str, Any]] = None, now: Optional[int] = None) -> Dict[str, Any]:
    expected = expected or {}
    reasons: List[str] = []
    now_ms = now if now is not None else int(time.time() * 1000)
    expires_at = receipt.get("expiresAt")
    try:
        from datetime import datetime

        expires = int(datetime.fromisoformat(str(expires_at).replace("Z", "+00:00")).timestamp() * 1000)
    except Exception:
        expires = -1
    expired = expires <= now_ms
    if expired:
        reasons.append("receipt_expired")
    reasons.extend(clearance_receipt_field_reasons(receipt))
    if expected.get("commercePaymentId"):
        if receipt.get("commercePaymentId") != expected.get("commercePaymentId"):
            reasons.append("commerce_payment_binding_mismatch")
    payment = receipt.get("payment") if isinstance(receipt.get("payment"), dict) else {}
    for field in (
        "network", "payer", "payTo", "asset", "amount", "resource", "scheme", "paymentFlow",
        "payloadHash", "requirementsHash", "authorizationNonce", "paymentNonce", "authorizationHash",
    ):
        wanted = expected.get(field)
        if wanted is None or wanted == "":
            continue
        actual = payment.get(field)
        if actual is None:
            reasons.append(f"payment_{field}_missing")
            continue
        case_insensitive = field in ("payer", "payTo", "asset")
        equal = str(actual).lower() == str(wanted).lower() if case_insensitive else str(actual) == str(wanted)
        if not equal:
            reasons.append(f"payment_{field}_mismatch")
    if expected.get("receiptHash"):
        if not receipt.get("receiptHash"):
            reasons.append("receipt_hash_missing")
        elif str(receipt["receiptHash"]).lower() != str(expected["receiptHash"]).lower():
            reasons.append("receipt_hash_mismatch")
    if expected.get("expectedHost"):
        wanted_host = _normalize_host(expected["expectedHost"])
        binding = receipt.get("intentBinding") if isinstance(receipt.get("intentBinding"), dict) else None
        bound = (binding or {}).get("expectedHost") or (binding or {}).get("actualHost") or receipt.get("expectedHost")
        if bound:
            if _normalize_host(str(bound)) != wanted_host:
                reasons.append("intent_binding_host_mismatch")
        elif binding is not None:
            reasons.append("intent_binding_host_missing")
    if isinstance(receipt.get("intentBinding"), dict) and receipt["intentBinding"].get("status") == "mismatched" and "intent_binding_host_mismatch" not in reasons:
        reasons.append("INTENT_BINDING_MISMATCHED")
    unique = list(dict.fromkeys(reasons))
    return {"ok": len(unique) == 0, "expired": expired, "reasons": unique}


def _post_json(url: str, payload: Dict[str, Any], timeout_ms: int, opener: Any = None) -> Dict[str, Any]:
    request = urllib.request.Request(
        url,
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
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8", "replace") if hasattr(error, "read") else ""
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            body = raw or None
        return {"status": error.code, "body": body}
    try:
        body = json.loads(raw) if raw else None
    except Exception:
        body = raw or None
    return {"status": status, "body": body}


def issue_clearance_receipt(request: Any, base_url: str = DEFAULT_BASE_URL, timeout_ms: int = 10_000, opener: Any = None) -> Dict[str, Any]:
    if not isinstance(request, dict):
        return {"ok": False, "status": 0, "error": "request_malformed"}
    if not is_supported_clearance_network(request.get("network")):
        return {"ok": False, "status": 0, "error": "network_not_supported"}
    for key in ("payer", "payTo", "asset"):
        if not isinstance(request.get(key), str) or not _ADDRESS.fullmatch(request[key]):
            return {"ok": False, "status": 0, "error": f"{key}_malformed"}
    if not isinstance(request.get("amount"), str) or not _DECIMAL.fullmatch(request["amount"]):
        return {"ok": False, "status": 0, "error": "amount_malformed"}
    if "ttlSeconds" in request and not is_allowed_clearance_ttl(request.get("ttlSeconds")):
        return {"ok": False, "status": 0, "error": "ttl_not_allowed"}
    if "commercePaymentId" in request and not is_valid_commerce_payment_id(request.get("commercePaymentId")):
        return {"ok": False, "status": 0, "error": "commerce_payment_id_malformed"}
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, (int, float)) or timeout_ms < 100 or timeout_ms > 60_000:
        return {"ok": False, "status": 0, "error": "timeout_malformed"}
    payload = dict(request)
    payload.setdefault("ttlSeconds", CLEARANCE_DEFAULT_TTL_SECONDS)
    try:
        response = _post_json(f"{base_url.rstrip('/')}{CLEARANCE_ISSUE_ROUTES['issue']}", payload, timeout_ms, opener)
    except SafeUrlError as exc:
        return {"ok": False, "status": 0, "error": exc.code, "detail": str(exc)}
    except (TimeoutError, socket.timeout) as exc:
        return {"ok": False, "status": 0, "error": "issuance_timeout", "detail": str(exc)}
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return {"ok": False, "status": 0, "error": "issuance_timeout", "detail": str(exc)}
        return {"ok": False, "status": 0, "error": "issuance_unreachable", "detail": str(exc)}
    except OSError as exc:
        if "timed out" in str(exc).lower():
            return {"ok": False, "status": 0, "error": "issuance_timeout", "detail": str(exc)}
        return {"ok": False, "status": 0, "error": "issuance_unreachable", "detail": str(exc)}
    except Exception as exc:
        detail = str(exc)
        if "timed out" in detail.lower() or "timeout" in type(exc).__name__.lower():
            return {"ok": False, "status": 0, "error": "issuance_timeout", "detail": detail}
        return {"ok": False, "status": 0, "error": "issuance_unreachable", "detail": detail}
    body = response["body"]
    if response["status"] < 200 or response["status"] >= 300:
        error = body.get("error") if isinstance(body, dict) and isinstance(body.get("error"), str) else f"issuance_http_{response['status']}"
        return {"ok": False, "status": response["status"], "body": body, "error": error}
    receipt = body.get("receipt") if isinstance(body, dict) and isinstance(body.get("receipt"), dict) else body
    if not isinstance(receipt, dict) or not isinstance(receipt.get("receiptId"), str):
        return {"ok": False, "status": response["status"], "body": body, "error": "receipt_missing"}
    return {"ok": True, "status": response["status"], "receipt": receipt, "body": body}


def _clearance_network_label(network: Any) -> Optional[Dict[str, Any]]:
    if network == CLEARANCE_NETWORK:
        return {"networkLabel": "Base", "testnet": False}
    if network == CLEARANCE_TESTNET_NETWORK:
        return {"networkLabel": "Base Sepolia", "testnet": True}
    return None


def list_clearance_receipts_by_wallet(
    address: Any,
    role: str = "payer",
    cursor: Optional[str] = None,
    limit: int = CLEARANCE_BY_WALLET_DEFAULT_LIMIT,
    network: Optional[str] = None,
    base_url: str = DEFAULT_BASE_URL,
    timeout_ms: int = 10_000,
    public_keys: Optional[Iterable[Any]] = None,
    verify_offline: bool = False,
    opener: Any = None,
) -> Dict[str, Any]:
    def fail(error: str, status: int = 0) -> Dict[str, Any]:
        return {
            "ok": False, "status": status, "items": [], "limit": CLEARANCE_BY_WALLET_DEFAULT_LIMIT,
            "nextCursor": None, "role": role if role in CLEARANCE_BY_WALLET_ROLES else "payer",
            "lookup": "free", "verify": "GET /api/x402/clearance/verify", "error": error,
        }

    if not isinstance(address, str) or not _ADDRESS.fullmatch(address.strip()):
        return fail("address_malformed")
    if role not in CLEARANCE_BY_WALLET_ROLES:
        return fail("role_malformed")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > CLEARANCE_BY_WALLET_MAX_LIMIT:
        return fail("limit_malformed")
    if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 300 or not re.fullmatch(r"[A-Za-z0-9_.:\-=+]+", cursor)):
        return fail("cursor_malformed")
    if network is not None and not is_supported_clearance_network(network):
        return fail("network_not_supported")
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, (int, float)) or timeout_ms < 100 or timeout_ms > 60_000:
        return fail("timeout_malformed")
    params = {"address": address.strip().lower(), "role": role, "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    if network:
        params["network"] = network
    url = f"{base_url.rstrip('/')}{CLEARANCE_BY_WALLET_ROUTE}?{urllib.parse.urlencode(params)}"
    request = urllib.request.Request(url, headers={"accept": "application/json"})
    try:
        if opener is not None:
            with opener(request, timeout=timeout_ms / 1000) as response:
                status = getattr(response, "status", 200)
                raw = response.read().decode("utf-8", "replace")
        else:
            with urllib.request.urlopen(request, timeout=timeout_ms / 1000) as response:
                status = getattr(response, "status", 200)
                raw = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8", "replace") if hasattr(error, "read") else ""
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            body = None
        out = fail(body.get("error") if isinstance(body, dict) and isinstance(body.get("error"), str) else f"by_wallet_http_{error.code}", error.code)
        return out
    except Exception:
        return fail("by_wallet_unreachable")
    try:
        body = json.loads(raw) if raw else None
    except Exception:
        body = None
    if status < 200 or status >= 300 or not isinstance(body, dict) or body.get("ok") is not True:
        error = body.get("error") if isinstance(body, dict) and isinstance(body.get("error"), str) else f"by_wallet_http_{status}"
        return fail(error, status)
    keys = list(public_keys or [])
    items: List[Dict[str, Any]] = []
    for raw_item in body.get("items") if isinstance(body.get("items"), list) else []:
        if not isinstance(raw_item, dict):
            continue
        item = dict(raw_item)
        receipt = item.get("receipt")
        payment = receipt.get("payment") if isinstance(receipt, dict) else None
        payment_network = payment.get("network") if isinstance(payment, dict) else None
        # A label can never override the signed payment.network.
        derived = _clearance_network_label(payment_network)
        if derived:
            server_label = item.get("networkLabel")
            server_testnet = item.get("testnet")
            label_disagrees = server_label is not None and (
                not isinstance(server_label, str) or server_label != derived["networkLabel"]
            )
            testnet_disagrees = server_testnet is not None and (
                not isinstance(server_testnet, bool) or server_testnet != derived["testnet"]
            )
            item["networkLabel"] = derived["networkLabel"]
            item["testnet"] = derived["testnet"]
            if label_disagrees or testnet_disagrees:
                item["networkLabelMismatch"] = True
            else:
                item.pop("networkLabelMismatch", None)
        else:
            if not isinstance(item.get("networkLabel"), str):
                item.pop("networkLabel", None)
            if not isinstance(item.get("testnet"), bool):
                item.pop("testnet", None)
            item.pop("networkLabelMismatch", None)
        # Guard in case the server ignores the network query parameter.
        if network and payment_network != network:
            continue
        item["offlineVerification"] = (
            verify_clearance_receipt(receipt, keys) if verify_offline and isinstance(receipt, dict) and keys else None
        )
        items.append(item)
    return {
        "ok": True,
        "status": status,
        "items": items,
        "limit": limit,
        "nextCursor": body.get("nextCursor") if isinstance(body.get("nextCursor"), str) else None,
        "role": body.get("role") if body.get("role") in CLEARANCE_BY_WALLET_ROLES else role,
        "lookup": "free",
        "verify": body.get("verify") if isinstance(body.get("verify"), str) else "GET /api/x402/clearance/verify",
    }


# Receipt anchor inclusion proofs -------------------------------------------------


def compute_receipt_anchor_leaf(input_obj: Any) -> str:
    if not isinstance(input_obj, dict):
        raise TypeError("anchor leaf input must be an object.")
    digest = input_obj.get("receiptDigest")
    issuance_id = input_obj.get("issuanceId")
    issued_at_ms = input_obj.get("issuedAtMs")
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        raise TypeError("receiptDigest must be 64 hex characters.")
    if not is_valid_clearance_issuance_id(issuance_id):
        raise TypeError("issuanceId must match v8iss_ + 32 lowercase hex.")
    if not is_valid_whole_timestamp_ms(issued_at_ms):
        raise TypeError("issuedAtMs must be a non-negative whole integer.")
    return hashlib.sha256(canonicalize_jcs({
        "receiptDigest": digest.lower(),
        "issuanceId": issuance_id,
        "issuedAtMs": issued_at_ms,
    }).encode("utf-8")).hexdigest()


def compute_receipt_anchor_leaf_for_receipt(receipt: Dict[str, Any]) -> str:
    if not isinstance(receipt, dict):
        raise TypeError("receipt must be an object.")
    digest = receipt.get("receiptDigest")
    if isinstance(digest, str):
        digest = digest[2:] if digest.startswith("0x") else digest
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        raise TypeError("receipt.receiptDigest must be 64 hex characters.")
    return compute_receipt_anchor_leaf({
        "receiptDigest": digest,
        "issuanceId": receipt.get("issuanceId"),
        "issuedAtMs": receipt.get("issuedAtMs"),
    })


def _anchor_pair(left: str, right: str) -> str:
    return hashlib.sha256(bytes.fromhex(left + right)).hexdigest()


def compute_receipt_anchor_root(leaves: Sequence[str]) -> Dict[str, Any]:
    if not isinstance(leaves, (list, tuple)) or len(leaves) == 0:
        raise TypeError("leaves must be a non-empty array.")
    cleaned: List[str] = []
    for leaf in leaves:
        if not isinstance(leaf, str) or not _HEX64.fullmatch(leaf):
            raise TypeError("each anchor leaf must be 64 hex characters.")
        cleaned.append(leaf.lower())
    level = sorted(cleaned)
    levels = [level]
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_anchor_pair(left, right))
        levels.append(nxt)
        level = nxt
    return {"root": level[0], "levels": levels}


def build_receipt_anchor_proof(leaves: Sequence[str], leaf: str) -> Dict[str, Any]:
    target = leaf.lower() if isinstance(leaf, str) else ""
    if not _HEX64.fullmatch(target):
        raise TypeError("leaf must be 64 hex characters.")
    built = compute_receipt_anchor_root(leaves)
    levels = built["levels"]
    try:
        index = levels[0].index(target)
    except ValueError:
        raise TypeError("leaf is not in the anchor set.")
    siblings: List[str] = []
    for depth in range(len(levels) - 1):
        level = levels[depth]
        pair_index = index + 1 if index % 2 == 0 else index - 1
        siblings.append(level[pair_index] if 0 <= pair_index < len(level) else level[index])
        index //= 2
    return {"leaf": target, "siblings": siblings, "root": built["root"]}


def verify_receipt_anchor_proof(proof: Any, expected: Optional[Dict[str, Any]] = None) -> bool:
    try:
        if not isinstance(proof, dict):
            return False
        expected = expected or {}
        leaf = str(proof.get("leaf") or proof.get("leafHash") or "").lower()
        root = str(proof.get("root") or "").lower()
        if root.startswith("0x"):
            root = root[2:]
        siblings = proof.get("siblings") if "siblings" in proof else proof.get("proof", [])
        if not _HEX64.fullmatch(leaf) or not _HEX64.fullmatch(root):
            return False
        if not isinstance(siblings, list) or len(siblings) > 64:
            return False
        if expected.get("root") and str(expected["root"]).lower().removeprefix("0x") != root:
            return False
        if expected.get("leaf") and str(expected["leaf"]).lower() != leaf:
            return False
        current = leaf
        for sibling_raw in siblings:
            if not isinstance(sibling_raw, str) or not _HEX64.fullmatch(sibling_raw):
                return False
            sibling = sibling_raw.lower()
            current = _anchor_pair(current, sibling) if current <= sibling else _anchor_pair(sibling, current)
        return current == root
    except Exception:
        return False


def verify_receipt_anchor_for_receipt(receipt: Any, proof: Any, public_keys: Iterable[Any]) -> Dict[str, Any]:
    checked = verify_clearance_receipt(receipt, public_keys)
    if not checked["valid"]:
        return {"valid": False, "reason": checked["reason"], "leaf": None}
    try:
        leaf = compute_receipt_anchor_leaf_for_receipt(receipt)
    except Exception:
        return {"valid": False, "reason": "anchor_leaf_unavailable", "leaf": None}
    if not verify_receipt_anchor_proof(proof, {"leaf": leaf}):
        return {"valid": False, "reason": "anchor_proof_invalid", "leaf": leaf}
    return {"valid": True, "reason": None, "leaf": leaf}


# Base Sepolia clearing compatibility ---------------------------------------------


def check_clearing_compatibility(receipt: Any, scheme: Optional[str] = None, has_selectable_nonce: Optional[bool] = None) -> Dict[str, Any]:
    payment = receipt.get("payment") if isinstance(receipt, dict) and isinstance(receipt.get("payment"), dict) else {}
    network = payment.get("network", "")
    chosen_scheme = scheme or payment.get("scheme") or (receipt.get("scheme") if isinstance(receipt, dict) else None) or "exact"
    reasons: List[str] = []
    if not is_supported_clearance_network(network):
        reasons.append("network_not_supported")
    selectable = bool(payment.get("authorizationNonce") or payment.get("paymentNonce")) if has_selectable_nonce is None else bool(has_selectable_nonce)
    clearing = isinstance(chosen_scheme, str) and "clearing" in chosen_scheme.lower()
    if not selectable:
        reasons.append("nonce_not_selectable")
    can_bind = is_supported_clearance_network(network) and (selectable or clearing)
    if can_bind and not selectable:
        reasons = []
    note = (
        "The receipt binds to a payment with a selectable nonce."
        if selectable
        else "The clearing scheme has no selectable nonce; the existing nonce-first fallback applies."
        if clearing
        else "No selectable nonce is available for this payment scheme."
    )
    return {
        "ok": can_bind,
        "network": network,
        "scheme": chosen_scheme,
        "supported": is_supported_clearance_network(network),
        "selectableNonce": selectable,
        "fallback": "nonce_first" if selectable else "none",
        "canBind": can_bind,
        "reasons": reasons,
        "note": note,
    }
