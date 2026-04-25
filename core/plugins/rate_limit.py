# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Actively probe the target to detect rate-limit behaviour."""
from __future__ import annotations

import time

from ..http_client import http_get, is_rate_limited
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

BURST_SIZE = 10
BURST_DELAY_SECONDS = 0.1


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    if not ctx.detect_rate_limit:
        result.add(
            "Security",
            "Rate limiting",
            "info",
            "Detection disabled (use --detect-rate-limit)",
            0,
            0,
        )
        return

    observed_statuses: list[int] = []
    triggered_at: int | None = None
    retry_after: str | None = None

    for request_index in range(BURST_SIZE):
        response = http_get(domain, "/", use_https=True, timeout=6.0, max_bytes=500)
        if response is None:
            continue
        observed_statuses.append(response.status)
        if is_rate_limited(response):
            triggered_at = request_index + 1
            retry_after = response.headers.get("retry-after")
            break
        time.sleep(BURST_DELAY_SECONDS)

    if triggered_at is not None:
        detail = f"Rate limit triggered after {triggered_at} requests"
        if retry_after:
            detail += f" (Retry-After: {retry_after})"
        io.ok(detail)
        result.add("Security", "Rate limiting", "ok", detail, 5, 5)
    else:
        unique_statuses = set(observed_statuses)
        io.warn(
            f"No rate limit observed after {BURST_SIZE} requests "
            f"(statuses: {unique_statuses})"
        )
        result.add(
            "Security",
            "Rate limiting",
            "warn",
            f"No limit after {BURST_SIZE} requests",
            1,
            5,
        )


PLUGIN = Plugin(
    name="rate_limit",
    title="Rate-limit detection",
    run=run,
    description="Send a short burst of requests to detect rate limiting (opt-in).",
    requires_dns=True,
    weight=130,
    tags=("security",),
)
