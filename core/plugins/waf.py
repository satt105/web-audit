# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Detect Web Application Firewalls / CDNs, passively and via active probes."""
from __future__ import annotations

from typing import Dict, List, Tuple

from ..http_client import http_get
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

# (product_name, header_name, value_substring)
# Empty substring means "only look for the header's presence".
WAF_HEADER_SIGNATURES: Tuple[Tuple[str, str, str], ...] = (
    ("Cloudflare", "server", "cloudflare"),
    ("Cloudflare", "cf-ray", ""),
    ("Cloudflare", "cf-cache-status", ""),
    ("AWS CloudFront", "server", "cloudfront"),
    ("AWS CloudFront", "x-amz-cf-id", ""),
    ("AWS ALB", "server", "awselb"),
    ("Akamai", "server", "akamai"),
    ("Akamai", "x-akamai-transformed", ""),
    ("Fastly", "server", "fastly"),
    ("Fastly", "x-served-by", "cache-"),
    ("Sucuri", "server", "sucuri"),
    ("Sucuri", "x-sucuri-id", ""),
    ("Sucuri", "x-sucuri-cache", ""),
    ("Imperva Incapsula", "x-iinfo", ""),
    ("Imperva Incapsula", "x-cdn", "incapsula"),
    ("F5 BIG-IP ASM", "server", "big-ip"),
    ("Barracuda", "server", "barracuda"),
    ("Wordfence", "server", "wordfence"),
    ("ModSecurity", "server", "mod_security"),
    ("Azure Front Door", "x-azure-ref", ""),
    ("StackPath", "server", "stackpath"),
    ("BunnyCDN", "server", "bunnycdn"),
    ("OVH", "server", "ovh"),
)

WAF_COOKIE_SIGNATURES: Tuple[Tuple[str, str], ...] = (
    ("Cloudflare", "__cfduid"),
    ("Cloudflare", "__cf_bm"),
    ("Cloudflare", "cf_clearance"),
    ("Incapsula", "incap_ses"),
    ("Incapsula", "visid_incap"),
    ("BIG-IP", "ts"),
    ("BIG-IP", "bigipserver"),
    ("AWS ALB", "awsalb"),
    ("AWS ALB", "awsalbcors"),
)

# Intentionally benign strings that still look hostile enough to trip WAFs.
ATTACK_PROBES: Tuple[str, ...] = (
    "/?q=<script>alert(1)</script>",
    "/?id=1%27%20OR%20%271%27=%271",
    "/?cmd=;cat%20/etc/passwd",
    "/?path=../../../../etc/passwd",
)

BLOCK_STATUSES = frozenset({401, 403, 406, 418, 429, 501, 503})

BLOCK_BODY_MARKERS: Tuple[str, ...] = (
    "blocked",
    "web application firewall",
    "access denied",
    "attention required",
    "request blocked",
    "security violation",
)


def _match_waf_signatures(headers: Dict[str, str]) -> List[str]:
    """Return every WAF product detected through header/cookie signatures."""
    hits: set[str] = set()
    for product, header_name, needle in WAF_HEADER_SIGNATURES:
        value = headers.get(header_name.lower(), "").lower()
        if not value:
            continue
        if not needle or needle.lower() in value:
            hits.add(product)

    set_cookie = headers.get("set-cookie", "").lower()
    for product, cookie_name in WAF_COOKIE_SIGNATURES:
        if cookie_name.lower() in set_cookie:
            hits.add(product)
    return sorted(hits)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    baseline = http_get(domain, "/", use_https=True, timeout=8.0, max_bytes=4_000)
    if baseline is None:
        io.warn("Unable to reach target over HTTPS for WAF probe")
        result.add(
            "Security",
            "WAF detection",
            "info",
            "Target unreachable over HTTPS",
            0,
            8,
        )
        return

    detected_products = _match_waf_signatures(baseline.headers)

    active_triggered = False
    active_statuses: List[int] = []
    for probe_path in ATTACK_PROBES:
        response = http_get(
            domain, probe_path, use_https=True, timeout=6.0, max_bytes=2_000
        )
        if response is None:
            continue

        active_statuses.append(response.status)

        for product in _match_waf_signatures(response.headers):
            if product not in detected_products:
                detected_products.append(product)

        if response.status in BLOCK_STATUSES:
            active_triggered = True

        body = response.text(5000).lower()
        if any(marker in body for marker in BLOCK_BODY_MARKERS):
            active_triggered = True

    if detected_products and active_triggered:
        io.ok(f"WAF detected and actively blocking: {', '.join(detected_products)}")
        result.add(
            "Security",
            "WAF detection",
            "ok",
            f"Detected: {', '.join(detected_products)} | actively blocked probes",
            8,
            8,
        )
    elif detected_products:
        io.ok(f"WAF signature detected: {', '.join(detected_products)}")
        result.add(
            "Security",
            "WAF detection",
            "ok",
            f"Detected: {', '.join(detected_products)}",
            6,
            8,
        )
    elif active_triggered:
        io.warn("Unknown WAF-like behavior (probes blocked)")
        result.add(
            "Security",
            "WAF detection",
            "warn",
            f"Unknown WAF, probe statuses: {active_statuses}",
            4,
            8,
        )
    else:
        io.fail("No WAF detected")
        result.add("Security", "WAF detection", "fail", "No WAF detected", 0, 8)


PLUGIN = Plugin(
    name="waf",
    title="WAF / CDN protection",
    run=run,
    description="Detect a WAF or CDN through header fingerprints and active probes.",
    requires_dns=True,
    weight=55,
    tags=("security",),
)
