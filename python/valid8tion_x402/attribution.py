"""Integrator attribution header sent on Valid8 API requests."""

from typing import Any, Dict, Mapping, Optional
import re

VALID8_INTEGRATOR_HEADER = "X-Valid8-Integrator"

_INTEGRATOR_PATTERN = re.compile(r"^[\x20-\x7e]{1,128}$")


def normalize_integrator(value: Any) -> Optional[str]:
    """Return a trimmed integrator id, or None when absent or invalid."""
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if not _INTEGRATOR_PATTERN.match(trimmed):
        return None
    return trimmed


def integrator_headers(value: Any) -> Dict[str, str]:
    """Header mapping for an integrator id. Empty when absent or invalid."""
    normalized = normalize_integrator(value)
    if normalized is None:
        return {}
    return {VALID8_INTEGRATOR_HEADER: normalized}


def with_integrator_header(
    headers: Optional[Mapping[str, str]] = None, value: Any = None
) -> Dict[str, str]:
    """Return a copy of headers with the integrator header applied."""
    merged: Dict[str, str] = dict(headers or {})
    merged.update(integrator_headers(value))
    return merged
