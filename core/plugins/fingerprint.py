# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Detect external dependencies and technology-leaking headers."""
from __future__ import annotations

import re
import urllib.parse

from ..http_client import http_get
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

_SRC_HREF_PATTERN = re.compile(r"(?:src|href)=['\"]([^'\"]+)['\"]", re.IGNORECASE)
_META_GENERATOR_PATTERN = re.compile(
    r"<meta[^>]+name=['\"]generator['\"][^>]+content=['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)

FINGERPRINT_HEADERS: tuple[str, ...] = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "via",
)


def _extract_external_hosts(html: str, domain: str) -> set[str]:
    """Return every external host referenced by ``src`` / ``href`` attributes."""
    found: set[str] = set()
    domain_lc = domain.lower()

    for raw_url in _SRC_HREF_PATTERN.findall(html):
        candidate = raw_url.strip()
        if candidate.startswith("//"):
            candidate = f"https:{candidate}"
        if not (candidate.startswith("http://") or candidate.startswith("https://")):
            continue
        try:
            host = urllib.parse.urlparse(candidate).hostname
        except ValueError:
            continue
        if not host:
            continue
        host_lc = host.lower()
        if host_lc == domain_lc or host_lc.endswith(f".{domain_lc}"):
            continue
        found.add(host_lc)
    return found


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    response = http_get(domain, "/", use_https=True, timeout=10.0, max_bytes=300_000)
    if response is None:
        result.add(
            "Exposure",
            "Fingerprinting collection",
            "info",
            "Unable to connect over HTTPS",
            0,
            0,
        )
        return

    body = response.text()
    external_hosts = _extract_external_hosts(body, domain)
    if external_hosts:
        io.warn(f"External dependencies: {len(external_hosts)} host(s)")
        result.add(
            "Exposure",
            "External dependencies",
            "warn",
            ", ".join(sorted(external_hosts)[:8]),
            2,
            6,
        )
    else:
        io.ok("No visible external dependency")
        result.add(
            "Exposure",
            "External dependencies",
            "ok",
            "No visible external dependency",
            6,
            6,
        )

    signals: list[str] = []
    for header_name in FINGERPRINT_HEADERS:
        value = response.headers.get(header_name)
        if value:
            signals.append(f"{header_name}: {value}")

    generator_match = _META_GENERATOR_PATTERN.search(body)
    if generator_match:
        signals.append(f"generator: {generator_match.group(1).strip()}")

    if not signals:
        io.ok("No obvious technology signature")
        result.add(
            "Exposure",
            "Technology fingerprinting",
            "ok",
            "No obvious signature",
            8,
            8,
        )
        return

    leaks_version = any(re.search(r"\d", signal) for signal in signals)
    detail = " | ".join(signals[:4])
    if leaks_version:
        io.fail(f"Version leaks: {' | '.join(signals[:3])}")
        result.add("Exposure", "Technology fingerprinting", "fail", detail, 0, 8)
    else:
        io.warn(f"Technology signatures: {' | '.join(signals[:3])}")
        result.add("Exposure", "Technology fingerprinting", "warn", detail, 4, 8)


PLUGIN = Plugin(
    name="fingerprint",
    title="External dependencies and fingerprinting",
    run=run,
    description="Detect third-party assets and tech fingerprinting headers.",
    requires_dns=True,
    weight=60,
    tags=("http", "exposure"),
)
