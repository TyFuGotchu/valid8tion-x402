"""Mode 1 receipt-first (precheck) verification, RFC 8785 JCS, and remote helpers.

This module mirrors the TypeScript ``receipt-first-v2`` verifier used by
valid8tion-x402. It is network-free unless a remote helper is called.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from decimal import Decimal
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

try:  # pragma: no cover - exercised through the dependency
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except Exception:  # pragma: no cover
    InvalidSignature = Exception  # type: ignore
    Ed25519PublicKey = None  # type: ignore

RECEIPT_FIRST_V2_VERSION = "1"
RECEIPT_FIRST_V2_MODE = "receipt_first_eip3009_nonce"

RECEIPT_FIRST_V2_REQUIRED_FIELDS = (
    "version",
    "mode",
    "issuer",
    "payer",
    "resource",
    "termsHash",
    "verdict",
    "standing",
    "intentBinding",
    "payToProof",
    "checkedAt",
    "expiry",
    "keyId",
    "signature",
)

RECEIPT_FIRST_V2_PAYTO_OUTCOMES = (
    "verified",
    "absent",
    "unchecked",
    "forwarded",
    "malformed",
)

RECEIPT_FIRST_V2_RESULT_CODES = (
    "BOUND",
    "NONCE_IN_RECEIPT",
    "MISSING_FIELD",
    "WRONG_MODE",
    "NOT_CANONICAL",
    "NONCE_NOT_RECEIPT_DIGEST",
    "ISSUER_NOT_ORIGIN",
    "MISSING_ALGORITHM",
    "WRONG_ALGORITHM",
    "KEY_NOT_PUBLISHED",
    "BAD_SIGNATURE",
    "TERMS_MISMATCH",
    "RESOURCE_MISMATCH",
    "ISSUER_IS_SELLER",
    "PAYER_MISMATCH",
    "PAYMENT_NOT_TERMS",
    "NOT_APPROVED",
    "EVIDENCE_FAILED",
    "PAYTO_FAILED",
    "POLICY_NOT_PINNED",
    "POLICY_UNAVAILABLE",
    "POLICY_MISMATCH",
    "AUTHORIZATION_OUTLIVES_RECEIPT",
    "OUTSIDE_RECEIPT_WINDOW",
    "ISSUER_NOT_ALLOWED",
)

_MAX_SAFE_INTEGER = 2 ** 53


class JcsCanonicalizationError(ValueError):
    code = "NOT_CANONICAL"

    def __init__(self, message: str = "Value is not valid RFC 8785 JCS.") -> None:
        super().__init__(message)
        self.name = "JcsCanonicalizationError"


def _is_unpaired_surrogate(value: str) -> bool:
    # Python stores valid surrogate pairs as one code point above 0xFFFF, so any
    # code point in the surrogate range is unpaired.
    for char in value:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _json_quote(value: str) -> str:
    if _is_unpaired_surrogate(value):
        raise JcsCanonicalizationError("Unpaired UTF-16 surrogate in JSON string.")
    out: List[str] = ['"']
    escapes = {
        '"': '\\"',
        "\\": "\\\\",
        "\b": "\\b",
        "\t": "\\t",
        "\n": "\\n",
        "\f": "\\f",
        "\r": "\\r",
    }
    for char in value:
        mapped = escapes.get(char)
        if mapped is not None:
            out.append(mapped)
        elif ord(char) < 0x20:
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _float_repr_shortest(value: float) -> Tuple[str, int]:
    """Return (digits, k) with value = 0.digits * 10**k for a finite positive float."""
    text = repr(value)
    if "e" in text or "E" in text:
        mantissa, exponent_text = re.split("[eE]", text)
        exponent = int(exponent_text)
    else:
        mantissa, exponent = text, 0
    if "." in mantissa:
        whole, frac = mantissa.split(".", 1)
    else:
        whole, frac = mantissa, ""
    digits = (whole + frac).lstrip("0")
    if not digits:
        return "0", 1
    # value = int(whole+frac) * 10**(exponent - len(frac))
    exp = exponent - len(frac)
    digits = digits.rstrip("0")
    stripped = len((whole + frac).lstrip("0")) - len(digits)
    exp += stripped
    return digits, len(digits) + exp


def js_number_to_string(value: Any) -> str:
    """ECMAScript Number::toString for JSON numbers (base 10, shortest form)."""
    if isinstance(value, bool):
        raise JcsCanonicalizationError("Boolean is not a JSON number.")
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, float):
        raise JcsCanonicalizationError("Not a JSON number.")
    if not math.isfinite(value):
        raise JcsCanonicalizationError("Non-finite JSON number.")
    if value == 0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    negative = value < 0
    digits, k = _float_repr_shortest(abs(value))
    n = len(digits)
    if k <= -6:
        mantissa = digits[0] + ("." + digits[1:] if n > 1 else "")
        text = "%se%d" % (mantissa, k - 1)
        if k - 1 >= 0:
            text = "%se+%d" % (mantissa, k - 1)
    elif k <= 0:
        text = "0." + "0" * (-k) + digits
    elif k >= n:
        if k <= 21:
            text = digits + "0" * (k - n)
        else:
            mantissa = digits[0] + ("." + digits[1:] if n > 1 else "")
            text = "%se+%d" % (mantissa, k - 1)
    else:
        text = digits[:k] + "." + digits[k:]
    return ("-" if negative else "") + text


def js_number_to_string_lenient(value: Any) -> str:
    """JS String(number) for scalar field matching, including huge integers."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) < _MAX_SAFE_INTEGER:
            return str(value)
        # JS parses JSON integers as doubles; format through float when finite.
        try:
            as_float = float(value)
        except OverflowError:
            as_float = math.inf if value > 0 else -math.inf
        if math.isfinite(as_float) and abs(as_float) < _MAX_SAFE_INTEGER:
            return str(int(as_float))
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
        if abs(value) >= _MAX_SAFE_INTEGER:
            return str(int(value)) if value == math.trunc(value) else repr(value)
        return js_number_to_string(value)
    return str(value)


def _number_to_jcs(value: Any) -> str:
    if isinstance(value, bool):
        raise JcsCanonicalizationError("Boolean is not a JSON number.")
    if isinstance(value, int):
        if value >= _MAX_SAFE_INTEGER or value <= -_MAX_SAFE_INTEGER:
            raise JcsCanonicalizationError("integer too large for JCS")
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise JcsCanonicalizationError("Non-finite JSON number.")
        if abs(value) >= _MAX_SAFE_INTEGER:
            raise JcsCanonicalizationError("integer too large for JCS")
        if value == 0:
            return "0"
        if value.is_integer():
            return str(int(value))
        return js_number_to_string(value)
    raise JcsCanonicalizationError("Unsupported JSON value.")


def _write_jcs(value: Any, seen: set) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _json_quote(value)
    if isinstance(value, (int, float)):
        return _number_to_jcs(value)
    if isinstance(value, (list, tuple)):
        marker = id(value)
        if marker in seen:
            raise JcsCanonicalizationError("Cyclic JSON value.")
        seen.add(marker)
        try:
            items: List[str] = []
            for item in value:
                items.append(_write_jcs(item, seen))
            return "[" + ",".join(items) + "]"
        finally:
            seen.discard(marker)
    if isinstance(value, dict):
        marker = id(value)
        if marker in seen:
            raise JcsCanonicalizationError("Cyclic JSON value.")
        seen.add(marker)
        try:
            keys: List[str] = []
            for key in value.keys():
                if not isinstance(key, str):
                    raise JcsCanonicalizationError("Non-string object key.")
                if _is_unpaired_surrogate(key):
                    raise JcsCanonicalizationError("Unpaired UTF-16 surrogate in JSON string.")
                keys.append(key)
            keys.sort(key=lambda item: item.encode("utf-16-be"))
            fields: List[str] = []
            for key in keys:
                entry = value[key]
                if entry is None:
                    rendered = "null"
                else:
                    rendered = _write_jcs(entry, seen)
                fields.append(_json_quote(key) + ":" + rendered)
            return "{" + ",".join(fields) + "}"
        finally:
            seen.discard(marker)
    raise JcsCanonicalizationError("Unsupported JSON value.")


def canonicalize_jcs(value: Any) -> str:
    """Strict RFC 8785 JCS canonicalization."""
    try:
        return _write_jcs(value, set())
    except RecursionError as exc:
        raise JcsCanonicalizationError("Cyclic or too deep JSON value.") from exc


jcs_canonicalize = canonicalize_jcs


def _sha256_hex_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def jcs_sha256_hex(value: Any) -> str:
    return _sha256_hex_text(canonicalize_jcs(value))


def jcs_digest(value: Any) -> str:
    return "0x" + jcs_sha256_hex(value)


def compute_jcs_digest(value: Any) -> str:
    return jcs_digest(value)


def compute_receipt_digest(receipt: Any) -> str:
    """0x + SHA-256(JCS(receipt without signature)); own keys such as __proto__ stay."""
    if not isinstance(receipt, dict) or isinstance(receipt, list):
        raise JcsCanonicalizationError("A receipt object is required.")
    body = {key: value for key, value in receipt.items() if key != "signature"}
    return jcs_digest(body)


receipt_first_digest = compute_receipt_digest


def compute_terms_hash(accepted: Any) -> str:
    return jcs_digest(accepted)


receipt_first_terms_hash = compute_terms_hash


def compute_policy_version(policy_object: Any) -> str:
    return "sha256:" + jcs_sha256_hex(policy_object)


def policy_from_body(body: Any) -> Any:
    """Parse a fetched 200 policy response body.

    Non-JSON text (or a non-string body) becomes NaN, which has no JCS form and
    matches no digest. JSON null stays None.
    """
    if not isinstance(body, str):
        return math.nan
    try:
        return json.loads(
            body,
            parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)),
        )
    except Exception:
        return math.nan


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> Optional[bytes]:
    if not isinstance(text, str):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        return None
    try:
        padding = "=" * (-len(text) % 4)
        return base64.urlsafe_b64decode(text + padding)
    except Exception:
        return None


def rfc7638_thumbprint(jwk_or_x: Any) -> Optional[str]:
    if jwk_or_x is None:
        return None
    if isinstance(jwk_or_x, str):
        raw = _b64url_decode(jwk_or_x)
        if raw is None:
            return None
        x = _b64url_encode(raw)
        try:
            return _b64url_encode(
                hashlib.sha256(
                    canonicalize_jcs({"crv": "Ed25519", "kty": "OKP", "x": x}).encode("utf-8")
                ).digest()
            )
        except Exception:
            return None
    if not isinstance(jwk_or_x, dict):
        return None
    if (
        jwk_or_x.get("kty") != "OKP"
        or jwk_or_x.get("crv") != "Ed25519"
        or not isinstance(jwk_or_x.get("x"), str)
    ):
        return None
    raw = _b64url_decode(jwk_or_x.get("x"))
    if raw is None:
        return None
    x = _b64url_encode(raw)
    try:
        return _b64url_encode(
            hashlib.sha256(
                canonicalize_jcs({"crv": "Ed25519", "kty": "OKP", "x": x}).encode("utf-8")
            ).digest()
        )
    except Exception:
        return None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_whole(value: Any) -> bool:
    if not _is_number(value):
        return False
    if isinstance(value, float):
        return value.is_integer() or not math.isfinite(value)
    return True


def _finite_whole(value: Any) -> bool:
    if not _is_number(value):
        return False
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer()
    return True


def _clock_whole(value: Any) -> bool:
    """Clock values are whole numbers; +/-Infinity passes, NaN does not."""
    if not _is_number(value):
        return False
    if isinstance(value, float):
        return value.is_integer() or math.isinf(value)
    return True


def _absent(value: Any) -> bool:
    return value is None or value == ""


_MISSING = object()


def _own(record: Any, key: str) -> Any:
    if not isinstance(record, dict) or key not in record:
        return _MISSING
    return record[key]


def _is_record(value: Any) -> bool:
    return isinstance(value, dict)


def _scalar_text(value: Any) -> Optional[str]:
    """Lowercase string or safe-integer text.

    None for every other value: a list or boolean is not an address or an amount,
    and a JSON number of 2^53 or more has already been rounded by a parser that
    reads doubles, so it matches nothing. Send larger amounts as strings.
    """
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value) if abs(value) < _MAX_SAFE_INTEGER else None
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer() and abs(value) < _MAX_SAFE_INTEGER:
            return str(int(value))
    return None


def _same_field(left: Any, right: Any) -> bool:
    left_text = _scalar_text(left)
    if left_text is None or left_text == "":
        return False
    return left_text == _scalar_text(right)


def _dict_outcome(value: Any) -> Any:
    return value.get("outcome") if isinstance(value, dict) else None


def _uint(value: Any) -> float:
    text = _scalar_text(value)
    if text is None or not re.fullmatch(r"[0-9]+", text):
        return math.nan
    try:
        return float(text)
    except (ValueError, OverflowError):
        return math.inf


def _make_result(result: str, issuer: Optional[str], key_thumbprint: Optional[str]) -> Dict[str, Any]:
    bound = result == "BOUND"
    return {
        "result": result,
        "code": result,
        "ok": bound,
        "bound": bound,
        "issuer": issuer,
        "keyThumbprint": key_thumbprint,
    }


def _ipv6_whatwg(address: Any) -> Optional[str]:
    try:
        import ipaddress

        parsed = ipaddress.IPv6Address(address)
    except Exception:
        return None
    pieces = [int.from_bytes(parsed.packed[i : i + 2], "big") for i in range(0, 16, 2)]
    best_start = -1
    best_len = 0
    current_start = -1
    current_len = 0
    for index, piece in enumerate(pieces):
        if piece == 0:
            if current_start < 0:
                current_start = index
                current_len = 1
            else:
                current_len += 1
            if current_len > best_len:
                best_start = current_start
                best_len = current_len
        else:
            current_start = -1
            current_len = 0
    if best_len < 2:
        return ":".join("%x" % piece for piece in pieces)
    left = ":".join("%x" % piece for piece in pieces[:best_start])
    right = ":".join("%x" % piece for piece in pieces[best_start + best_len :])
    if not left and not right:
        return "::"
    if not left:
        return "::" + right
    if not right:
        return left + "::"
    return left + "::" + right


def _canonical_ipv4(host: str) -> Optional[str]:
    parts = host.split(".")
    if len(parts) != 4:
        return None
    values: List[int] = []
    for part in parts:
        if not re.fullmatch(r"[0-9]{1,3}", part):
            return None
        if len(part) > 1 and part.startswith("0"):
            return None
        number = int(part)
        if number > 255:
            return None
        values.append(number)
    return ".".join(str(value) for value in values)


def _is_https_origin(value: Any) -> bool:
    """WHATWG https origin equality: the canonical origin must equal the input text."""
    if not isinstance(value, str) or not value.startswith("https://"):
        return False
    rest = value[len("https://") :]
    if not rest:
        return False
    for marker in ("/", "?", "#", "\\"):
        if marker in rest:
            return False
    if "@" in rest:
        return False
    host_part = rest
    port_part: Optional[str] = None
    if rest.startswith("["):
        close = rest.find("]")
        if close < 0:
            return False
        inner = rest[1:close]
        canonical = _ipv6_whatwg(inner)
        if canonical is None or canonical != inner:
            return False
        host_part = rest[: close + 1]
        remainder = rest[close + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                return False
            port_part = remainder[1:]
    else:
        if ":" in rest:
            host_text, port_part = rest.split(":", 1)
            host_part = host_text
        if not host_part:
            return False
        if host_part.lower() != host_part:
            return False
        if "%" in host_part or any(ord(char) > 0x7F for char in host_part):
            return False
        if all(char in "0123456789." for char in host_part):
            canonical = _canonical_ipv4(host_part)
            if canonical is None or canonical != host_part:
                return False
        else:
            if not re.fullmatch(r"[a-z0-9.-]+", host_part):
                return False
            if host_part.startswith(".") or ".." in host_part:
                return False
            for label in host_part.rstrip(".").split("."):
                if not label or len(label) > 63:
                    return False
                if label.startswith("-") or label.endswith("-"):
                    return False
    if port_part is not None:
        if not re.fullmatch(r"[0-9]+", port_part):
            return False
        try:
            port = int(port_part)
        except ValueError:
            return False
        if port <= 0 or port > 65535:
            return False
        if str(port) != port_part:
            return False
        if port == 443:
            return False
    return True


def _ipv4_part_number(part: str) -> Optional[int]:
    if not part:
        return None
    try:
        if part.lower().startswith("0x"):
            if not re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
                return None
            return int(part[2:], 16)
        if len(part) > 1 and part.startswith("0"):
            if not re.fullmatch(r"[0-7]+", part):
                return None
            return int(part, 8)
        if not re.fullmatch(r"[0-9]+", part):
            return None
        return int(part, 10)
    except Exception:
        return None


def _whatwg_ipv4(host: str) -> Optional[str]:
    """WHATWG IPv4 parser (decimal, octal, hex and one-to-four part forms)."""
    if not host:
        return None
    parts = host.split(".")
    if len(parts) > 4 or any(part == "" for part in parts):
        return None
    numbers: List[int] = []
    for part in parts:
        number = _ipv4_part_number(part)
        if number is None:
            return None
        numbers.append(number)
    if any(number > 255 for number in numbers[:-1]):
        return None
    if numbers[-1] > 256 ** (5 - len(numbers)) - 1:
        return None
    value = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        value += number * 256 ** (3 - index)
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _host_of_url(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    try:
        scheme_index = value.find("://")
        if scheme_index < 0:
            return ""
        rest = value[scheme_index + 3 :]
        authority = re.split(r"[/?#\\]", rest, maxsplit=1)[0]
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        host = authority
        if host.startswith("["):
            close = host.find("]")
            if close < 0:
                return ""
            inner = host[1:close]
            canonical = _ipv6_whatwg(inner)
            host = canonical if canonical is not None else inner
        else:
            if ":" in host:
                host = host.split(":", 1)[0]
            if "%" in host:
                from urllib.parse import unquote

                host = unquote(host)
            host = host.lower()
            if any(ord(char) > 0x7F for char in host):
                try:
                    host = ".".join(
                        label.encode("idna").decode("ascii")
                        for label in host.split(".")
                        if label
                    )
                except Exception:
                    return ""
            elif host:
                last = host.split(".")[-1]
                numeric_last = (
                    re.fullmatch(r"[0-9]+", last) is not None
                    or re.fullmatch(r"0[xX][0-9a-fA-F]+", last) is not None
                )
                if numeric_last or all(char in "0123456789." for char in host):
                    canonical = _whatwg_ipv4(host)
                    if canonical is None:
                        return ""
                    host = canonical
        return host.lower().rstrip(".")
    except Exception:
        return ""


def _is_ip_literal(host: str) -> bool:
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", host):
        return True
    if ":" in host:
        return _ipv6_whatwg(host) is not None
    return False


def public_suffix_owner(host: str, rules: Any) -> str:
    normalized = host.lower()
    if normalized.startswith("["):
        normalized = normalized[1:]
    if normalized.endswith("]"):
        normalized = normalized[:-1]
    normalized = normalized.rstrip(".")
    if not normalized:
        return ""
    if _is_ip_literal(normalized):
        return normalized
    if isinstance(rules, (list, tuple, set)):
        rule_set = {rule for rule in rules if isinstance(rule, str)}
    else:
        rule_set = set()
    parts = normalized.split(".")

    def tail(count: int) -> str:
        return ".".join(parts[len(parts) - count :])

    matched = 1
    for index in range(1, len(parts) + 1):
        if ("!" + tail(index)) in rule_set:
            matched = index - 1
            break
        if tail(index) in rule_set or (
            index > 1 and ("*." + tail(index - 1)) in rule_set
        ):
            matched = index
    if len(parts) > matched:
        return tail(matched + 1)
    return normalized


receipt_first_owner = public_suffix_owner
registrable_domain = public_suffix_owner


def _find_issuer_key(jwks: Any, kid: Any) -> Optional[Tuple[Optional[bytes], Optional[str]]]:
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
        return (None, None)
    thumbprint = rfc7638_thumbprint(jwk)
    if thumbprint is None:
        return (None, None)
    return (raw, thumbprint)


def _verify_ed25519_raw(public_raw: Optional[bytes], message: bytes, signature: bytes) -> bool:
    try:
        if public_raw is None or len(public_raw) != 32 or len(signature) != 64:
            return False
        if Ed25519PublicKey is None:
            return False
        key = Ed25519PublicKey.from_public_bytes(public_raw)
        key.verify(signature, message)
        return True
    except Exception:
        return False


_CONTEXT_KEYS = (
    "accepted",
    "authorization",
    "requestedUrl",
    "jwks",
    "policyObject",
    "publicSuffixes",
)


def _has_missing_context(input_obj: Any, pre_settlement: bool) -> bool:
    if not isinstance(input_obj, dict):
        return True
    policy_body = input_obj.get("policyBody")
    for key in _CONTEXT_KEYS:
        if key not in input_obj or input_obj.get(key) is _MISSING:
            if key == "policyObject" and isinstance(policy_body, str):
                continue
            return True
    clock_key = "now" if pre_settlement else "settledAt"
    if clock_key not in input_obj:
        return True
    clock = input_obj.get(clock_key)
    if clock is None or not _clock_whole(clock):
        return True
    return False


def _verify_core(input_obj: Any, pre_settlement: bool) -> Dict[str, Any]:
    issuer: Optional[str] = None
    try:
        if not isinstance(input_obj, dict):
            return _make_result("MISSING_FIELD", None, None)
        receipt_raw = input_obj.get("receipt")
        if isinstance(receipt_raw, dict) and isinstance(receipt_raw.get("issuer"), str):
            issuer = receipt_raw.get("issuer")
        if _has_missing_context(input_obj, pre_settlement):
            return _make_result("MISSING_FIELD", issuer, None)
        if not isinstance(receipt_raw, dict):
            return _make_result("MISSING_FIELD", issuer, None)

        r = receipt_raw
        accepted = input_obj.get("accepted")
        authorization = input_obj.get("authorization")
        au = authorization if isinstance(authorization, dict) else {}
        requested_url = input_obj.get("requestedUrl")
        jwks = input_obj.get("jwks")
        policy_body = input_obj.get("policyBody")
        policy_object = input_obj.get("policyObject")
        if isinstance(policy_body, str):
            policy_object = policy_from_body(policy_body)
        public_suffixes = input_obj.get("publicSuffixes")
        settled_at = 0 if pre_settlement else input_obj.get("settledAt")
        pre_now = input_obj.get("now") if pre_settlement else 0
        accepted_keys_present = "acceptedKeys" in input_obj
        accepted_keys = input_obj.get("acceptedKeys")

        if "nonce" in r or "authorizationHash" in r:
            return _make_result("NONCE_IN_RECEIPT", issuer, None)
        for field in RECEIPT_FIRST_V2_REQUIRED_FIELDS:
            value = r.get(field) if field in r else None
            if _absent(value):
                return _make_result("MISSING_FIELD", issuer, None)
        if not _is_whole(r.get("checkedAt")) or not _is_whole(r.get("expiry")):
            return _make_result("MISSING_FIELD", issuer, None)
        if r.get("version") != RECEIPT_FIRST_V2_VERSION or r.get("mode") != RECEIPT_FIRST_V2_MODE:
            return _make_result("WRONG_MODE", issuer, None)

        try:
            receipt_digest = jcs_digest(
                {key: value for key, value in r.items() if key != "signature"}
            )
            terms_hash = jcs_digest(accepted)
        except Exception:
            return _make_result("NOT_CANONICAL", issuer, None)

        if not _same_field(au.get("nonce"), receipt_digest):
            return _make_result("NONCE_NOT_RECEIPT_DIGEST", issuer, None)
        if not isinstance(r.get("issuer"), str):
            return _make_result("ISSUER_NOT_ORIGIN", issuer, None)
        if not _is_https_origin(r.get("issuer")):
            return _make_result("ISSUER_NOT_ORIGIN", issuer, None)
        if _absent(r.get("alg")):
            return _make_result("MISSING_ALGORITHM", issuer, None)
        if r.get("alg") != "Ed25519":
            return _make_result("WRONG_ALGORITHM", issuer, None)

        key = _find_issuer_key(jwks, r.get("keyId"))
        if key is None:
            return _make_result("KEY_NOT_PUBLISHED", issuer, None)
        raw_key, thumbprint = key
        signature_value = r.get("signature")
        if (
            not isinstance(signature_value, str)
            or not re.fullmatch(r"0x[0-9a-f]{128}", signature_value)
            or not _verify_ed25519_raw(
                raw_key,
                bytes.fromhex(receipt_digest[2:]),
                bytes.fromhex(signature_value[2:]),
            )
        ):
            return _make_result("BAD_SIGNATURE", issuer, thumbprint)
        if r.get("termsHash") != terms_hash:
            return _make_result("TERMS_MISMATCH", issuer, thumbprint)
        if r.get("resource") != requested_url:
            return _make_result("RESOURCE_MISMATCH", issuer, thumbprint)

        issuer_host = _host_of_url(r.get("issuer"))
        resource_host = _host_of_url(requested_url if isinstance(requested_url, str) else "")
        suffix_rules = public_suffixes if isinstance(public_suffixes, list) else []
        if public_suffix_owner(issuer_host, suffix_rules) == public_suffix_owner(
            resource_host, suffix_rules
        ):
            return _make_result("ISSUER_IS_SELLER", issuer, thumbprint)

        if not _same_field(r.get("payer"), au.get("from")):
            return _make_result("PAYER_MISMATCH", issuer, thumbprint)
        if (
            not isinstance(accepted, dict)
            or not _same_field(au.get("to"), accepted.get("payTo"))
            or not _same_field(au.get("value"), accepted.get("amount"))
        ):
            return _make_result("PAYMENT_NOT_TERMS", issuer, thumbprint)
        if accepted.get("network") not in ("eip155:8453", "eip155:84532"):
            return _make_result("PAYMENT_NOT_TERMS", issuer, thumbprint)
        if r.get("verdict") != "approve":
            return _make_result("NOT_APPROVED", issuer, thumbprint)
        if _dict_outcome(r.get("standing")) != "pass" or _dict_outcome(r.get("intentBinding")) != "pass":
            return _make_result("EVIDENCE_FAILED", issuer, thumbprint)
        if _dict_outcome(r.get("payToProof")) not in RECEIPT_FIRST_V2_PAYTO_OUTCOMES:
            return _make_result("PAYTO_FAILED", issuer, thumbprint)

        intent_binding = r.get("intentBinding") if isinstance(r.get("intentBinding"), dict) else {}
        policy_version = intent_binding.get("policyVersion")
        if not isinstance(policy_version, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", policy_version
        ):
            return _make_result("POLICY_NOT_PINNED", issuer, thumbprint)
        if policy_object is None:
            return _make_result("POLICY_UNAVAILABLE", issuer, thumbprint)
        try:
            policy_digest = compute_policy_version(policy_object)
        except Exception:
            return _make_result("POLICY_MISMATCH", issuer, thumbprint)
        if policy_version != policy_digest:
            return _make_result("POLICY_MISMATCH", issuer, thumbprint)

        valid_before = _uint(au.get("validBefore"))
        expiry = float(r.get("expiry"))
        if not (valid_before <= expiry):
            return _make_result("AUTHORIZATION_OUTLIVES_RECEIPT", issuer, thumbprint)
        checked_at = float(r.get("checkedAt"))
        if pre_settlement:
            if not (checked_at <= expiry and float(pre_now) <= expiry):
                return _make_result("OUTSIDE_RECEIPT_WINDOW", issuer, thumbprint)
        elif not (checked_at <= float(settled_at) and float(settled_at) <= expiry):
            return _make_result("OUTSIDE_RECEIPT_WINDOW", issuer, thumbprint)

        if accepted_keys_present and accepted_keys is not None:
            if not isinstance(accepted_keys, list):
                return _make_result("ISSUER_NOT_ALLOWED", issuer, thumbprint)
            listed = thumbprint is not None and any(
                isinstance(item, str) and item == thumbprint for item in accepted_keys
            )
            if not listed:
                return _make_result("ISSUER_NOT_ALLOWED", issuer, thumbprint)

        return _make_result("BOUND", issuer, thumbprint)
    except Exception:
        return _make_result("MISSING_FIELD", issuer, None)


def verify_receipt_first_v2(input_obj: Any) -> Dict[str, Any]:
    """Verify one Mode 1 receipt after settlement; never raises."""
    return _verify_core(input_obj, False)


decide_receipt_first_v2 = verify_receipt_first_v2
check_receipt_first_v2 = verify_receipt_first_v2
verify_receipt_first_receipt = verify_receipt_first_v2
evaluate_receipt_first_v2 = verify_receipt_first_v2


def verify_receipt_first_v2_pre_settlement(input_obj: Any) -> Dict[str, Any]:
    """Verify one Mode 1 receipt before settlement using ``now``; never raises."""
    return _verify_core(input_obj, True)


def is_receipt_first_v2_bound(input_obj: Any) -> bool:
    return bool(verify_receipt_first_v2(input_obj).get("bound"))


def parse_precheck_policy_response(
    status: Any, body: Any = None, policy_version: Any = None
) -> Dict[str, Any]:
    """Interpret a fetched precheck-policy response; never raises."""
    try:
        if isinstance(status, dict):
            record = status
            status_value = record.get("status")
            text = record.get("body")
            version = record.get("policyVersion", record.get("policy_version"))
        else:
            status_value = status
            text = body
            version = policy_version
        if (
            not _is_number(status_value)
            or isinstance(status_value, float) and not math.isfinite(status_value)
            or status_value < 200
            or status_value >= 300
        ):
            return {"ok": False, "code": "POLICY_UNAVAILABLE"}
        if not isinstance(text, str):
            return {"ok": False, "code": "POLICY_MISMATCH"}
        parsed = policy_from_body(text)
        if parsed is None:
            return {"ok": False, "code": "POLICY_UNAVAILABLE"}
        if not isinstance(version, str):
            return {"ok": False, "code": "POLICY_MISMATCH"}
        try:
            digest = compute_policy_version(parsed)
        except Exception:
            return {"ok": False, "code": "POLICY_MISMATCH"}
        if digest != version:
            return {"ok": False, "code": "POLICY_MISMATCH"}
        return {"ok": True, "policyObject": parsed}
    except Exception:
        return {"ok": False, "code": "POLICY_MISMATCH"}


def _remote_get(
    fetch: Optional[Callable[..., Any]], url: str, timeout_ms: int
) -> Optional[Tuple[int, str]]:
    try:
        if fetch is None:
            import httpx  # type: ignore

            try:
                response = httpx.get(
                    url,
                    timeout=timeout_ms / 1000.0,
                    follow_redirects=False,
                    headers={"accept": "application/json"},
                )
            except Exception:
                return None
            status = getattr(response, "status_code", None)
            text = getattr(response, "text", None)
            if not isinstance(status, int) or not isinstance(text, str):
                return None
            return status, text
        result = None
        try:
            result = fetch(url, timeout_ms)
        except TypeError:
            try:
                result = fetch(url)
            except Exception:
                return None
        except Exception:
            return None
        if isinstance(result, (tuple, list)) and len(result) == 2:
            status, text = result
            if isinstance(status, int) and isinstance(text, str):
                return status, text
            return None
        if isinstance(result, dict):
            status = result.get("status", result.get("status_code"))
            text = result.get("text", result.get("body"))
            if isinstance(status, int) and isinstance(text, str):
                return status, text
            return None
        status = getattr(result, "status_code", getattr(result, "status", None))
        text = getattr(result, "text", getattr(result, "body", None))
        if isinstance(status, int) and isinstance(text, str):
            return status, text
        return None
    except Exception:
        return None


def fetch_precheck_jwks(
    issuer: Any, fetch: Optional[Callable[..., Any]] = None, timeout_ms: int = 3000
) -> Optional[Dict[str, Any]]:
    try:
        if not _is_https_origin(issuer):
            return None
        result = _remote_get(fetch, issuer + "/.well-known/jwks.json", timeout_ms)
        if result is None:
            return None
        status, text = result
        if not 200 <= status < 300 or len(text) > 1_048_576:
            return None
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("keys"), list):
            return parsed
        return None
    except Exception:
        return None


def fetch_precheck_policy(
    issuer: Any,
    policy_version: Any,
    fetch: Optional[Callable[..., Any]] = None,
    timeout_ms: int = 3000,
) -> Dict[str, Any]:
    try:
        if not _is_https_origin(issuer):
            return {"ok": False, "code": "POLICY_UNAVAILABLE"}
        if not isinstance(policy_version, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", policy_version
        ):
            return {"ok": False, "code": "POLICY_UNAVAILABLE"}
        hexdigest = policy_version[len("sha256:") :]
        result = _remote_get(
            fetch, issuer + "/.well-known/precheck-policy/" + hexdigest + ".json", timeout_ms
        )
        if result is None:
            return {"ok": False, "code": "POLICY_UNAVAILABLE"}
        status, text = result
        if not 200 <= status < 300:
            return {"ok": False, "code": "POLICY_UNAVAILABLE"}
        if len(text) > 1_048_576:
            return {"ok": False, "code": "POLICY_MISMATCH"}
        return parse_precheck_policy_response(status, text, policy_version)
    except Exception:
        return {"ok": False, "code": "POLICY_UNAVAILABLE"}


def verify_precheck_receipt_remote(
    input_obj: Any,
    fetch: Optional[Callable[..., Any]] = None,
    timeout_ms: int = 3000,
) -> Dict[str, Any]:
    """Fetch issuer JWKS and policy object over HTTPS and verify the receipt; never raises."""
    issuer: Optional[str] = None
    try:
        if not isinstance(input_obj, dict):
            return {**_make_result("MISSING_FIELD", None, None), "jwks": None, "policyObject": None}
        receipt_raw = input_obj.get("receipt")
        if isinstance(receipt_raw, dict) and isinstance(receipt_raw.get("issuer"), str):
            issuer = receipt_raw.get("issuer")
        pre_settlement = "now" in input_obj
        receipt_record = receipt_raw if isinstance(receipt_raw, dict) else None
        intent_binding = (
            receipt_record.get("intentBinding")
            if receipt_record is not None and isinstance(receipt_record.get("intentBinding"), dict)
            else None
        )
        policy_version = (
            intent_binding.get("policyVersion")
            if isinstance(intent_binding, dict) and isinstance(intent_binding.get("policyVersion"), str)
            else None
        )

        if "jwks" in input_obj and input_obj.get("jwks") is not _MISSING:
            jwks = input_obj.get("jwks")
        elif _is_https_origin(issuer):
            jwks = fetch_precheck_jwks(issuer, fetch, timeout_ms)
        else:
            jwks = None

        if "policyObject" in input_obj and input_obj.get("policyObject") is not _MISSING:
            policy_object = input_obj.get("policyObject")
        elif isinstance(input_obj.get("policyBody"), str):
            policy_object = policy_from_body(input_obj.get("policyBody"))
        elif _is_https_origin(issuer) and policy_version is not None:
            parsed_policy = fetch_precheck_policy(issuer, policy_version, fetch, timeout_ms)
            if parsed_policy.get("ok"):
                policy_object = parsed_policy.get("policyObject")
            elif parsed_policy.get("code") == "POLICY_UNAVAILABLE":
                policy_object = None
            else:
                policy_object = {"__invalidPrecheckPolicy": True}
        else:
            policy_object = None

        base: Dict[str, Any] = {
            "receipt": receipt_raw,
            "accepted": input_obj.get("accepted"),
            "authorization": input_obj.get("authorization"),
            "requestedUrl": input_obj.get("requestedUrl"),
            "jwks": jwks,
            "policyObject": policy_object,
            "publicSuffixes": input_obj.get("publicSuffixes"),
        }
        if "acceptedKeys" in input_obj:
            base["acceptedKeys"] = input_obj.get("acceptedKeys")
        if "policyBody" in input_obj:
            base["policyBody"] = input_obj.get("policyBody")
        if pre_settlement:
            base["now"] = input_obj.get("now")
        elif "settledAt" in input_obj:
            base["settledAt"] = input_obj.get("settledAt")
        result = (
            verify_receipt_first_v2_pre_settlement(base)
            if pre_settlement
            else verify_receipt_first_v2(base)
        )
        return {**result, "jwks": jwks, "policyObject": policy_object}
    except Exception:
        return {**_make_result("MISSING_FIELD", issuer, None), "jwks": None, "policyObject": None}
