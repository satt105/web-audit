# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Verify the presence and quality of HTTP security headers."""
from __future__ import annotations

from typing import Callable, Tuple

from ..http_client import http_head
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO


def _is_valid_hsts(value: str) -> bool:
    if "max-age=" not in value:
        return False
    try:
        age_seconds = int(value.split("max-age=")[1].split(";")[0].strip())
    except (ValueError, IndexError):
        return False
    return age_seconds >= 31_536_000  # one year


def _is_valid_csp(value: str) -> bool:
    return len(value) > 10


def _is_valid_xfo(value: str) -> bool:
    return value.strip().upper() in {"DENY", "SAMEORIGIN"}


def _is_valid_xcto(value: str) -> bool:
    return value.strip().lower() == "nosniff"


_ALLOWED_REFERRER_VALUES = {
    "no-referrer",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "same-origin",
    "no-referrer-when-downgrade",
}


def _is_valid_referrer_policy(value: str) -> bool:
    return value.strip().lower() in _ALLOWED_REFERRER_VALUES


def _is_valid_permissions_policy(value: str) -> bool:
    return len(value) > 5


Validator = Callable[[str], bool]

SECURITY_HEADERS: Tuple[tuple[str, Validator, int], ...] = (
    ("Strict-Transport-Security", _is_valid_hsts, 10),
    ("Content-Security-Policy", _is_valid_csp, 10),
    ("X-Frame-Options", _is_valid_xfo, 8),
    ("X-Content-Type-Options", _is_valid_xcto, 8),
    ("Referrer-Policy", _is_valid_referrer_policy, 6),
    ("Permissions-Policy", _is_valid_permissions_policy, 6),
)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    response = http_head(domain, "/", use_https=True, timeout=10.0)
    if response is None:
        io.fail("Unable to retrieve headers over HTTPS")
        result.add("Headers", "HTTPS connection", "fail", "Connection failed", 0, 50)
        return

    io.info(f"Status HTTP: {response.status}")

    for header_name, validator, points in SECURITY_HEADERS:
        value = response.headers.get(header_name.lower())
        if value is None:
            io.fail(f"{header_name} missing")
            result.add("Headers", header_name, "fail", "Missing", 0, points)
        elif validator(value):
            io.ok(header_name)
            result.add("Headers", header_name, "ok", value[:80], points, points)
        else:
            io.warn(f"{header_name} weak value")
            result.add("Headers", header_name, "warn", value[:80], points // 2, points)


PLUGIN = Plugin(
    name="headers",
    title="HTTP security headers",
    run=run,
    description="Verify HSTS, CSP, X-Frame-Options and related security headers.",
    requires_dns=True,
    weight=80,
    tags=("http",),
)
