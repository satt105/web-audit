# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Discover subdomains from CT logs, passive DNS, DNS answers and wordlists."""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict

from config import USER_AGENT

from ..dns_utils import dns_query, host_resolves
from ..http_client import (
    HttpResponse,
    SoftNotFoundBaseline,
    http_get,
    is_real_page,
)
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO
from .wordlists import COMMON_SUBDOMAINS, SENSITIVE_SUBDOMAINS, dedup_ordered

_VALID_HOST_PATTERN = re.compile(r"^[a-z0-9.\-_]+$")


# -- External sources --------------------------------------------------------


def _fetch_crt_sh(domain: str, timeout: int = 15) -> set[str]:
    """Query https://crt.sh for certificate transparency entries."""
    encoded = urllib.parse.quote(domain, safe="")
    url = f"https://crt.sh/?q=%25.{encoded}&output=json"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    subdomains: set[str] = set()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw_body = response.read().decode("utf-8", errors="replace")
    except Exception:
        return subdomains

    try:
        data = json.loads(raw_body)
    except json.JSONDecodeError:
        return subdomains
    if not isinstance(data, list):
        return subdomains

    domain_lc = domain.lower()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for line in str(entry.get("name_value", "")).splitlines():
            candidate = line.strip().lstrip("*.").rstrip(".").lower()
            if not candidate or " " in candidate:
                continue
            if candidate == domain_lc or candidate.endswith(f".{domain_lc}"):
                subdomains.add(candidate)
    return subdomains


def _fetch_hackertarget(domain: str, timeout: int = 10) -> set[str]:
    """Query hackertarget.com for passive DNS results."""
    url = "https://api.hackertarget.com/hostsearch/" f"?q={urllib.parse.quote(domain)}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    subdomains: set[str] = set()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
    except Exception:
        return subdomains

    lower = body.lower()
    if "error" in lower or "api count exceeded" in lower:
        return subdomains

    domain_lc = domain.lower()
    for line in body.splitlines():
        host = line.split(",", 1)[0].strip().lower()
        if host and (host == domain_lc or host.endswith(f".{domain_lc}")):
            subdomains.add(host)
    return subdomains


def _extract_from_dns_records(domain: str) -> set[str]:
    """Extract hostnames referenced in the domain's own DNS records."""
    collected: set[str] = set()
    domain_lc = domain.lower()
    for record_type in ("CNAME", "MX", "NS", "SRV", "TXT"):
        answers = dns_query(domain, record_type)
        if not answers:
            continue
        for record in answers:
            raw = str(record)
            for token in re.split(r"[\s,]+", raw):
                candidate = token.strip().strip('"').strip("'").rstrip(".").lower()
                if not candidate or "." not in candidate:
                    continue
                if not _VALID_HOST_PATTERN.match(candidate):
                    continue
                if candidate.endswith(f".{domain_lc}"):
                    collected.add(candidate)
    return collected


# -- Candidate aggregation ---------------------------------------------------


def _collect_candidates(domain: str, io: PluginIO) -> tuple[set[str], Dict[str, int]]:
    domain_lc = domain.lower().strip(".")
    source_stats: Dict[str, int] = {
        "crtsh": 0,
        "hackertarget": 0,
        "dns": 0,
        "wordlist": 0,
    }
    discovered: set[str] = set()

    try:
        crt_results = _fetch_crt_sh(domain_lc)
        source_stats["crtsh"] = len(crt_results)
        discovered.update(crt_results)
    except Exception as exc:
        io.warn(f"crt.sh unavailable: {exc}")

    hackertarget_results = _fetch_hackertarget(domain_lc)
    source_stats["hackertarget"] = len(hackertarget_results)
    discovered.update(hackertarget_results)

    dns_results = _extract_from_dns_records(domain_lc)
    source_stats["dns"] = len(dns_results)
    discovered.update(dns_results)

    wordlist = dedup_ordered(list(SENSITIVE_SUBDOMAINS) + list(COMMON_SUBDOMAINS))
    wordlist_hosts = {f"{prefix}.{domain_lc}" for prefix in wordlist}
    source_stats["wordlist"] = len(wordlist_hosts)
    discovered.update(wordlist_hosts)

    discovered.discard(domain_lc)
    return discovered, source_stats


# -- Probing -----------------------------------------------------------------


def _probe_host(host: str, baseline_cache: dict) -> tuple[str, bool, int | None]:
    """Return ``(host, is_live_web, status_code)`` for a candidate host."""
    if not host_resolves(host):
        return (host, False, None)

    for use_https in (True, False):
        response: HttpResponse | None = http_get(
            host, "/", use_https=use_https, timeout=6.0, max_bytes=40_000
        )
        if response is None:
            continue
        cache_key = (host, use_https)
        baseline = baseline_cache.get(cache_key)
        if baseline is None:
            baseline = SoftNotFoundBaseline.capture(host, use_https=use_https)
            baseline_cache[cache_key] = baseline
        if is_real_page(response, baseline):
            return (host, True, response.status)
    return (host, False, None)


# -- Entry point -------------------------------------------------------------


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    candidates, source_stats = _collect_candidates(domain, io)
    io.info(
        "Sources: "
        f"crt.sh={source_stats['crtsh']} "
        f"hackertarget={source_stats['hackertarget']} "
        f"dns={source_stats['dns']} wordlist={source_stats['wordlist']}"
    )
    io.info(f"Unique candidates: {len(candidates)}")

    ordered_hosts = sorted(candidates)
    live_hosts: list[tuple[str, int]] = []
    resolved_only_hosts: list[str] = []
    baseline_cache: dict = {}
    parallelism = max(2, ctx.workers * 2)

    with ThreadPoolExecutor(max_workers=parallelism) as pool:
        futures = {
            pool.submit(_probe_host, host, baseline_cache): host
            for host in ordered_hosts
        }
        for future in as_completed(futures):
            host, is_live, status = future.result()
            if is_live and status is not None:
                live_hosts.append((host, status))
            elif host_resolves(host):
                resolved_only_hosts.append(host)

    live_hosts.sort()
    resolved_only_hosts.sort()

    sensitive_live = [
        host
        for host, _ in live_hosts
        if any(host.startswith(f"{prefix}.") for prefix in SENSITIVE_SUBDOMAINS)
    ]

    if sensitive_live:
        io.fail(f"Sensitive subdomains exposed: {', '.join(sensitive_live[:5])}")
        result.add(
            "Exposure",
            "Exposed dev/test/staging subdomains",
            "fail",
            ", ".join(sensitive_live[:8]),
            0,
            8,
        )
    else:
        result.add(
            "Exposure",
            "Exposed dev/test/staging subdomains",
            "ok",
            "None detected",
            8,
            8,
        )

    if live_hosts:
        preview = ", ".join(f"{host} ({status})" for host, status in live_hosts[:6])
        io.warn(f"Live subdomains ({len(live_hosts)}): {preview}")
        detail = f"{len(live_hosts)} live host(s): " + ", ".join(
            f"{host} ({status})" for host, status in live_hosts[:10]
        )
        status = "warn" if len(live_hosts) > 3 else "info"
        points = 2 if status == "warn" else 4
        result.add(
            "Exposure",
            "Discovered live subdomains",
            status,
            detail,
            points,
            6,
        )
    elif resolved_only_hosts:
        io.info(f"Resolved but not web-accessible: {len(resolved_only_hosts)}")
        result.add(
            "Exposure",
            "Discovered live subdomains",
            "info",
            f"{len(resolved_only_hosts)} resolved, none web-accessible",
            4,
            6,
        )
    else:
        io.ok("No additional subdomain detected")
        result.add(
            "Exposure",
            "Discovered live subdomains",
            "ok",
            "No additional subdomain detected",
            6,
            6,
        )


PLUGIN = Plugin(
    name="subdomains",
    title="Subdomain discovery and exposure",
    run=run,
    description="Discover subdomains via CT, passive DNS, DNS records and wordlists.",
    requires_dns=False,
    weight=40,
    tags=("dns", "exposure"),
)
