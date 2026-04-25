# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Verify that plain HTTP redirects to HTTPS."""
from __future__ import annotations

from ..http_client import http_head
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

REDIRECT_STATUSES = (301, 302, 307, 308)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    response = http_head(domain, "/", use_https=False, timeout=10.0)
    if response is None:
        io.info("No HTTP response (port 80 closed or blocked)")
        result.add(
            "Redirects",
            "HTTP to HTTPS",
            "info",
            "No HTTP response",
            5,
            10,
        )
        return

    if response.status in REDIRECT_STATUSES:
        location = response.headers.get("location", "")
        if location.startswith("https://"):
            points = 10 if response.status == 301 else 7
            io.ok(f"Redirect {response.status} -> {location[:80]}")
            result.add(
                "Redirects",
                "HTTP to HTTPS",
                "ok",
                f"{response.status} -> {location}",
                points,
                10,
            )
        else:
            io.warn(f"Redirect does not target HTTPS: {location[:80]}")
            result.add(
                "Redirects",
                "HTTP to HTTPS",
                "warn",
                f"{response.status} -> {location}",
                3,
                10,
            )
    elif response.status == 200:
        io.fail("HTTP returns 200 without redirecting")
        result.add("Redirects", "HTTP to HTTPS", "fail", "No redirect", 0, 10)
    else:
        io.info(f"HTTP status {response.status}")
        result.add(
            "Redirects",
            "HTTP to HTTPS",
            "info",
            f"Status {response.status}",
            5,
            10,
        )


PLUGIN = Plugin(
    name="redirects",
    title="HTTP to HTTPS redirect",
    run=run,
    description="Verify that port 80 redirects to HTTPS.",
    requires_dns=True,
    weight=90,
    tags=("http",),
)
