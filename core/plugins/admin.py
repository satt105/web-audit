# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Detect exposed admin / configuration endpoints on the target host."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from ..http_client import (
    HttpResponse,
    SoftNotFoundBaseline,
    http_get,
    is_real_page,
)
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

ADMIN_PATHS: tuple[str, ...] = (
    "/admin",
    "/admin/",
    "/administrator",
    "/administrator/",
    "/login",
    "/wp-admin",
    "/wp-admin/",
    "/wp-login.php",
    "/phpmyadmin",
    "/phpmyadmin/",
    "/manager/html",
    "/actuator",
    "/actuator/health",
    "/dashboard",
    "/user/login",
    "/.git/config",
    "/.env",
    "/server-status",
    "/server-info",
)

ADMIN_MARKERS: tuple[str, ...] = (
    "login",
    "sign in",
    "sign-in",
    "se connecter",
    "connexion",
    "username",
    "password",
    "mot de passe",
    "administration",
    "dashboard",
    "admin panel",
    "wp-login",
)


def _looks_like_real_admin(
    response: HttpResponse, baseline: SoftNotFoundBaseline
) -> bool:
    """Add an extra text-content heuristic on top of soft-404 detection."""
    if not is_real_page(response, baseline):
        return False
    body = response.text(60_000).lower()
    return any(marker in body for marker in ADMIN_MARKERS)


def _probe_single_path(
    host: str,
    path: str,
    https_baseline: SoftNotFoundBaseline | None,
    http_baseline: SoftNotFoundBaseline | None,
) -> tuple[str, int] | None:
    """Return ``(path, status)`` if the path looks like a real admin endpoint."""
    for use_https, baseline in (
        (True, https_baseline),
        (False, http_baseline),
    ):
        if baseline is None:
            continue
        response = http_get(
            host, path, use_https=use_https, timeout=6.0, max_bytes=80_000
        )
        if response is None:
            continue
        if _looks_like_real_admin(response, baseline):
            return (path, response.status)
    return None


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    https_baseline = SoftNotFoundBaseline.capture(domain, use_https=True)
    http_baseline = SoftNotFoundBaseline.capture(domain, use_https=False)

    if https_baseline.status is None and http_baseline.status is None:
        io.warn("Unable to establish 404 baseline; skipping admin scan")
        result.add(
            "Exposure",
            "Exposed admin interfaces",
            "info",
            "Baseline unavailable",
            0,
            10,
        )
        return

    exposed: list[tuple[str, int]] = []
    with ThreadPoolExecutor(max_workers=max(2, ctx.workers)) as pool:
        futures = [
            pool.submit(_probe_single_path, domain, path, https_baseline, http_baseline)
            for path in ADMIN_PATHS
        ]
        for future in as_completed(futures):
            match = future.result()
            if match is not None:
                exposed.append(match)

    exposed.sort()

    if exposed:
        preview = ", ".join(f"{path} ({status})" for path, status in exposed[:4])
        detail = ", ".join(f"{path} ({status})" for path, status in exposed[:6])
        io.fail(f"Admin endpoints detected: {preview}")
        result.add(
            "Exposure",
            "Exposed admin interfaces",
            "fail",
            detail,
            0,
            10,
        )
    else:
        io.ok("No obvious exposed admin interface (soft-404 aware)")
        result.add(
            "Exposure",
            "Exposed admin interfaces",
            "ok",
            "None detected",
            10,
            10,
        )


PLUGIN = Plugin(
    name="admin",
    title="Exposed admin interfaces",
    run=run,
    description="Probe common admin / config paths with soft-404 awareness.",
    requires_dns=False,
    weight=50,
    tags=("exposure",),
)
