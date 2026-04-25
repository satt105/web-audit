# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Thin wrappers around ``dnspython`` used by the audit plugins.

The real goal of this module is to centralise timeout handling, to provide
graceful fallbacks when a record cannot be resolved, and to expose a small
cache so that repeated lookups during one audit do not re-hit the resolver.
"""
from __future__ import annotations

import threading
from typing import Any

import dns.flags as dns_flags  # re-exported for callers
import dns.resolver as dns_resolver

from config import DEFAULT_DNS_LIFETIME, DEFAULT_DNS_TIMEOUT

__all__ = ["dns_flags", "dns_query", "host_resolves", "reset_dns_cache"]


_resolver = dns_resolver.Resolver()
_resolver.timeout = DEFAULT_DNS_TIMEOUT
_resolver.lifetime = DEFAULT_DNS_LIFETIME

_cache_lock = threading.Lock()
_cache: dict[tuple[str, str], Any] = {}


def reset_dns_cache() -> None:
    """Clear the in-process DNS cache (useful for long-running processes)."""
    with _cache_lock:
        _cache.clear()


def dns_query(domain: str, rdtype: str) -> Any:
    """Resolve ``rdtype`` records for ``domain`` with caching.

    Returns ``None`` whenever the lookup fails for any reason.  Results are
    cached per (domain, rdtype) pair to avoid repeated lookups from plugins
    that inspect the same record (for instance SPF / DMARC / MX).
    """
    key = (domain.lower().rstrip("."), rdtype.upper())

    with _cache_lock:
        if key in _cache:
            return _cache[key]

    try:
        answer = _resolver.resolve(domain, rdtype)
    except Exception:
        answer = None

    with _cache_lock:
        _cache[key] = answer
    return answer


def host_resolves(host: str) -> bool:
    """Return ``True`` if ``host`` has at least one A or AAAA record."""
    for rdtype in ("A", "AAAA"):
        if dns_query(host, rdtype):
            return True
    return False
