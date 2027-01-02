"""HTTPS and address checks for SDK requests.

Rejects non-HTTPS URLs, credentials, and literal private, loopback, or
link-local targets before a request can leave the caller process.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 1_048_576
DNS_TIMEOUT_SECONDS = 2.0

_BLOCKED_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)

# Built-in first-party API hosts. Proxy and VPN tools can map these names to a
# private fake-IP range, so the resolved-address step is skipped for them only.
FIRST_PARTY_HOSTS = frozenset({"valid8tion.xyz", "quicksilveralgo.com"})


def is_first_party_host(host: str) -> bool:
    return (host or "").strip().lower().rstrip(".") in FIRST_PARTY_HOSTS


class SafeUrlError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _blocked_ip(value: ipaddress._BaseAddress) -> bool:
    return bool(
        value.is_private
        or value.is_loopback
        or value.is_link_local
        or value.is_multicast
        or value.is_reserved
        or value.is_unspecified
    )


def _blocked_name(host: str) -> bool:
    return (
        not host
        or host in _BLOCKED_NAMES
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.isdigit()
    )


def assert_public_https_url(raw: str) -> str:
    try:
        parsed = urlparse(raw)
    except Exception as exc:
        raise SafeUrlError("url_invalid") from exc
    if parsed.scheme != "https":
        raise SafeUrlError("url_scheme_not_allowed")
    if parsed.username or parsed.password:
        raise SafeUrlError("url_credentials_not_allowed")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if _blocked_name(host):
        raise SafeUrlError("url_address_not_allowed")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and _blocked_ip(literal):
        raise SafeUrlError("url_address_not_allowed")
    if host.count(".") == 3 and all(part.isdigit() for part in host.split(".")):
        if any(len(part) > 1 and part.startswith("0") for part in host.split(".")):
            raise SafeUrlError("url_address_not_allowed")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SafeUrlError("url_port_not_allowed") from exc
    if port is not None and (port <= 0 or port > 65535):
        raise SafeUrlError("url_port_not_allowed")
    return raw


def assert_public_https_origin(value: str) -> str:
    text = (value or "").strip().rstrip("/")
    if not text:
        raise SafeUrlError("url_invalid")
    assert_public_https_url(text + "/")
    return text


def assert_resolved_public(host: str, timeout: float = DNS_TIMEOUT_SECONDS) -> None:
    normalized = (host or "").strip().lower().rstrip(".")
    if _blocked_name(normalized):
        raise SafeUrlError("url_address_not_allowed")
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    if literal is not None:
        if _blocked_ip(literal):
            raise SafeUrlError("url_address_not_allowed")
        return

    box: dict = {}

    def lookup() -> None:
        try:
            box["infos"] = socket.getaddrinfo(normalized, 443, type=socket.SOCK_STREAM)
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=lookup, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise SafeUrlError("dns_timeout")
    if "error" in box:
        raise SafeUrlError("dns_failed")
    infos = box.get("infos") or []
    if not infos:
        raise SafeUrlError("dns_empty")
    for info in infos:
        address = str(info[4][0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise SafeUrlError("url_address_not_allowed") from exc
        if _blocked_ip(ip):
            raise SafeUrlError("url_address_not_allowed")


def bounded_timeout(value: object, fallback: float) -> float:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return fallback
    if number != number or number <= 0:
        return fallback
    return min(number, 30.0)


def reject_oversized(response: object) -> None:
    headers = getattr(response, "headers", None)
    length = None
    if headers is not None:
        try:
            length = headers.get("content-length")
        except Exception:
            length = None
    if isinstance(length, str) and length.isdigit() and int(length) > MAX_RESPONSE_BYTES:
        raise SafeUrlError("response_too_large")
    content = getattr(response, "content", b"") or b""
    if isinstance(content, (bytes, bytearray)) and len(content) > MAX_RESPONSE_BYTES:
        raise SafeUrlError("response_too_large")
