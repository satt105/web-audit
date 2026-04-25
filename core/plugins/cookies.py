# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Inspect cookies set by the homepage and verify they are well flagged."""
from __future__ import annotations

from ..http_client import http_get
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

REQUIRED_FLAGS: tuple[str, ...] = ("secure", "httponly", "samesite")


def _parse_set_cookie(header_value: str) -> tuple[str, set[str]]:
    """Extract the cookie name and the set of lower-case attribute tokens."""
    parts = [part.strip() for part in header_value.split(";") if part.strip()]
    if not parts:
        return "", set()

    first = parts[0]
    name = first.split("=", 1)[0].strip()

    tokens: set[str] = set()
    for attribute in parts[1:]:
        token = attribute.split("=", 1)[0].strip().lower()
        if token:
            tokens.add(token)
    return name, tokens


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    response = http_get(domain, "/", use_https=True, timeout=10.0, max_bytes=2000)
    if response is None:
        io.info("Unable to retrieve cookies (connection failed)")
        result.add("Cookies", "Validation", "info", "Connection failed", 0, 0)
        return

    raw_cookies = response.headers_named("Set-Cookie")
    if not raw_cookies:
        io.ok("No cookie set by the homepage")
        result.add("Cookies", "Presence", "ok", "No cookie", 5, 5)
        return

    for raw_cookie in raw_cookies:
        name, flags = _parse_set_cookie(raw_cookie)
        if not name:
            continue

        missing = [flag for flag in REQUIRED_FLAGS if flag not in flags]
        missing_labels = {
            "secure": "Missing Secure",
            "httponly": "Missing HttpOnly",
            "samesite": "Missing SameSite",
        }
        issues = [missing_labels[item] for item in missing]

        if issues:
            io.warn(f"Cookie {name}: {', '.join(issues)}")
            result.add("Cookies", f"Cookie {name}", "warn", ", ".join(issues), 1, 5)
        else:
            io.ok(f"Cookie {name} properly flagged")
            result.add(
                "Cookies",
                f"Cookie {name}",
                "ok",
                "Secure, HttpOnly, SameSite",
                5,
                5,
            )


PLUGIN = Plugin(
    name="cookies",
    title="Cookies",
    run=run,
    description="Verify Secure / HttpOnly / SameSite flags on homepage cookies.",
    requires_dns=True,
    weight=110,
    tags=("http",),
)
