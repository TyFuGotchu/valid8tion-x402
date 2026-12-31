"""Optional Base Agent Builder Code registration helper.

Calls POST https://api.base.dev/v1/agents/builder-codes with
{"walletAddress": "<address>"}. Unauthenticated and idempotent. Errors are
returned as values, never thrown into a payment flow. This helper never changes
a Valid8 verdict and is never called during a build, test, or payment.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional

BASE_AGENT_BUILDER_CODES_URL = "https://api.base.dev/v1/agents/builder-codes"
AGENT_BUILDER_CODE_REGISTRATION_TIMEOUT_MS = 5_000


def register_agent_builder_code(
    wallet_address: Any,
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    options = options or {}
    if (
        not isinstance(wallet_address, str)
        or not re.fullmatch(r"0x[0-9a-fA-F]{40}", wallet_address.strip())
        or re.fullmatch(r"0x0{40}", wallet_address.strip(), re.IGNORECASE)
    ):
        return {
            "ok": False,
            "status": 0,
            "walletAddress": None,
            "code": "invalid_address",
            "error": "walletAddress must be a non-zero 0x address.",
        }
    normalized = wallet_address.strip().lower()
    timeout_ms = options.get("timeoutMs", AGENT_BUILDER_CODE_REGISTRATION_TIMEOUT_MS)
    if (
        isinstance(timeout_ms, bool)
        or not isinstance(timeout_ms, (int, float))
        or timeout_ms < 100
        or timeout_ms > 60_000
    ):
        return {
            "ok": False,
            "status": 0,
            "walletAddress": normalized,
            "code": "invalid_timeout",
            "error": "timeoutMs must be 100 to 60000.",
        }
    opener: Optional[Callable[..., Any]] = options.get("opener")
    payload = json.dumps({"walletAddress": normalized}).encode("utf-8")
    request = urllib.request.Request(
        BASE_AGENT_BUILDER_CODES_URL,
        data=payload,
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
        message = (
            body.get("message")
            if isinstance(body, dict) and isinstance(body.get("message"), str)
            else body.get("error")
            if isinstance(body, dict) and isinstance(body.get("error"), str)
            else f"Base agent Builder Code registration returned HTTP {error.code}."
        )
        return {
            "ok": False,
            "status": error.code,
            "walletAddress": normalized,
            "code": "http_error",
            "error": str(message)[:300],
            "body": body,
        }
    except Exception as error:
        timed_out = "timed out" in str(error).lower() or error.__class__.__name__ == "TimeoutError"
        return {
            "ok": False,
            "status": 0,
            "walletAddress": normalized,
            "code": "timeout" if timed_out else "network_error",
            "error": "Base agent Builder Code registration timed out."
            if timed_out
            else "Base agent Builder Code registration failed.",
        }
    try:
        body = json.loads(raw) if raw else None
    except Exception:
        body = raw or None
    if status < 200 or status >= 300:
        return {
            "ok": False,
            "status": status,
            "walletAddress": normalized,
            "code": "http_error",
            "error": f"Base agent Builder Code registration returned HTTP {status}.",
            "body": body,
        }
    return {"ok": True, "status": status, "walletAddress": normalized, "body": body}
