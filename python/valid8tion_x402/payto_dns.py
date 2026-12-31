"""DNS TXT payTo record parser and self-serve checker (v=x402payto1).

Accepts a= and payto=. Repeated keys are malformed. Both equal is accepted;
both different is malformed. The DoH endpoint is set by the package and bounded by a timeout.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

PAYTO_DNS_PREFIX = "_x402-payto"
PAYTO_DNS_VERSION = "x402payto1"
PAYTO_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DEFAULT_TIMEOUT_MS = 3_000

_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _normalize_address(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    return trimmed.lower() if _ADDRESS.fullmatch(trimmed) else None


def parse_x402_payto_txt_record(text: Any) -> Dict[str, Any]:
    malformed = lambda reason: {"ok": False, "outcome": "malformed", "addresses": [], "record": text if isinstance(text, str) else None, "reason": reason, "source": None}
    if not isinstance(text, str):
        return malformed("empty_record")
    record = re.sub(r"\s+", " ", text.strip())
    if not record:
        return malformed("empty_record")
    if len(record) > 1024:
        out = malformed("record_too_long")
        out["record"] = record[:200]
        return out
    parts = [part.strip() for part in record.split(";") if part.strip()]
    seen: Dict[str, List[str]] = {}
    for part in parts:
        if "=" not in part:
            return malformed("bad_pair")
        key, value = part.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key or not value or not re.fullmatch(r"[a-z0-9-]+", key):
            return malformed("bad_pair")
        seen.setdefault(key, []).append(value)
    version = seen.get("v")
    if not version or len(version) != 1 or version[0].lower() != PAYTO_DNS_VERSION:
        return malformed("unsupported_version")
    for key, values in seen.items():
        if len(values) > 1:
            return malformed(f"repeated_key_{key}")
    a = seen.get("a", [None])[0]
    payto = seen.get("payto", [None])[0]
    if not a and not payto:
        return malformed("missing_address")
    addresses: List[str] = []
    source = "a"
    normalized_a = None
    if a:
        normalized_a = _normalize_address(a)
        if not normalized_a:
            return malformed("bad_a_address")
        addresses.append(normalized_a)
    if payto:
        normalized_payto = _normalize_address(payto)
        if not normalized_payto:
            return malformed("bad_payto_address")
        if a:
            if normalized_a != normalized_payto:
                return malformed("a_payto_mismatch")
            source = "both"
        else:
            addresses.append(normalized_payto)
            source = "payto"
    return {"ok": True, "outcome": "verified", "addresses": addresses, "record": record, "source": source, "reason": None}


def evaluate_payto_records(address: Any, records: Any) -> Dict[str, Any]:
    target = _normalize_address(address)
    if not target:
        return {"ok": False, "outcome": "malformed", "addresses": [], "record": "", "reason": "bad_target_address", "source": None}
    if not isinstance(records, list) or len(records) == 0:
        return {"ok": True, "outcome": "absent", "addresses": [], "record": None, "source": None, "reason": None}
    parsed = []
    for record in records:
        one = parse_x402_payto_txt_record(record)
        if not one["ok"]:
            return one
        parsed.append(one)
    addresses = list(dict.fromkeys(addr for one in parsed for addr in one["addresses"]))
    for one in parsed:
        if target in one["addresses"]:
            return {"ok": True, "outcome": "verified", "addresses": addresses, "record": one["record"], "source": one["source"], "reason": None}
    first = parsed[0]
    return {"ok": True, "outcome": "mismatch", "addresses": addresses, "record": first["record"], "source": first["source"], "reason": None}


def is_valid_dns_domain(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    domain = value.strip().lower().rstrip(".")
    return bool(domain) and bool(_DOMAIN.fullmatch(domain))


def check_payto_dns(domain: Any, address: Any, timeout_ms: int = DEFAULT_TIMEOUT_MS, opener: Any = None) -> Dict[str, Any]:
    clean_domain = domain.strip().lower().rstrip(".") if isinstance(domain, str) else ""
    normalized = _normalize_address(address)
    base: Dict[str, Any] = {"domain": clean_domain or None, "address": normalized, "lookup": "dns_over_https"}
    if not normalized:
        return {**base, "ok": False, "recordName": None, "outcome": "malformed", "record": None, "addresses": [], "reason": "bad_address"}
    if not is_valid_dns_domain(clean_domain):
        return {**base, "ok": False, "recordName": None, "outcome": "malformed", "record": None, "addresses": [], "reason": "bad_domain"}
    record_name = f"{PAYTO_DNS_PREFIX}.{clean_domain}"
    publish = f'{record_name} TXT "v={PAYTO_DNS_VERSION}; a={normalized}"'
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, (int, float)) or timeout_ms < 100 or timeout_ms > 30_000:
        return {**base, "ok": False, "recordName": record_name, "outcome": "unchecked", "record": None, "addresses": [], "reason": "bad_timeout", "publishRecord": publish}
    url = f"{PAYTO_DOH_ENDPOINT}?{urllib.parse.urlencode({'name': record_name, 'type': 'TXT'})}"
    request = urllib.request.Request(url, headers={"accept": "application/dns-json"})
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
        if error.code == 404:
            return {**base, "ok": True, "recordName": record_name, "outcome": "absent", "record": None, "addresses": [], "publishRecord": publish}
        return {**base, "ok": False, "recordName": record_name, "outcome": "unchecked", "record": None, "addresses": [], "reason": f"doh_http_{error.code}", "publishRecord": publish}
    except Exception:
        return {**base, "ok": False, "recordName": record_name, "outcome": "unchecked", "record": None, "addresses": [], "reason": "doh_unreachable", "publishRecord": publish}
    if status == 404:
        return {**base, "ok": True, "recordName": record_name, "outcome": "absent", "record": None, "addresses": [], "publishRecord": publish}
    if status < 200 or status >= 300:
        return {**base, "ok": False, "recordName": record_name, "outcome": "unchecked", "record": None, "addresses": [], "reason": f"doh_http_{status}", "publishRecord": publish}
    try:
        parsed = json.loads(raw)
        answers = parsed.get("Answer") if isinstance(parsed, dict) else None
        records = []
        for answer in answers if isinstance(answers, list) else []:
            if isinstance(answer, dict) and answer.get("type") == 16 and isinstance(answer.get("data"), str):
                records.append(answer["data"].strip().strip('"').replace('\\"', '"'))
    except Exception:
        return {**base, "ok": False, "recordName": record_name, "outcome": "unchecked", "record": None, "addresses": [], "reason": "doh_malformed", "publishRecord": publish}
    evaluated = evaluate_payto_records(normalized, records)
    if not evaluated["ok"]:
        return {**base, "ok": True, "recordName": record_name, "outcome": "malformed", "record": evaluated.get("record"), "addresses": evaluated.get("addresses", []), "reason": evaluated.get("reason"), "publishRecord": publish}
    return {
        **base,
        "ok": True,
        "recordName": record_name,
        "outcome": evaluated["outcome"],
        "record": evaluated.get("record"),
        "addresses": evaluated.get("addresses", []),
        "publishRecord": None if evaluated["outcome"] == "verified" else publish,
    }
