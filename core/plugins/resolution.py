# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""DNS resolution, IPv6, reverse DNS, DNSSEC and CAA checks."""
from __future__ import annotations

import socket

from ..domain_utils import is_private_or_loopback
from ..dns_utils import dns_flags, dns_query
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO


def _resolve_ipv4(
    domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO
) -> str | None:
    try:
        ipv4 = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        io.fail(f"A record resolution failed: {exc}")
        result.add("DNS", "Resolution A", "fail", str(exc), 0, 5)
        ctx.dns_resolved_ip = None
        return None

    ctx.dns_resolved_ip = ipv4
    if is_private_or_loopback(ipv4):
        io.warn(f"A record resolution: {ipv4} (private / loopback)")
        result.add(
            "DNS",
            "Resolution A",
            "warn",
            f"{ipv4} (private/loopback)",
            2,
            5,
        )
    else:
        io.ok(f"A record resolution: {ipv4}")
        result.add("DNS", "Resolution A", "ok", ipv4, 5, 5)
    return ipv4


def _resolve_ipv6(domain: str, result: AuditResult, io: PluginIO) -> None:
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET6)
        ipv6 = infos[0][4][0] if infos else None
    except (socket.gaierror, IndexError):
        ipv6 = None

    if ipv6:
        io.ok(f"AAAA resolution: {ipv6}")
        result.add("DNS", "IPv6 (AAAA)", "ok", str(ipv6), 3, 3)
    else:
        io.warn("No AAAA record")
        result.add("DNS", "IPv6 (AAAA)", "warn", "Missing", 0, 3)


def _reverse_dns(ipv4: str, result: AuditResult, io: PluginIO) -> None:
    try:
        hostname = socket.gethostbyaddr(ipv4)[0]
    except (socket.herror, socket.gaierror):
        io.info("Reverse DNS: not configured")
        result.add("DNS", "Reverse DNS", "info", "Not configured")
        return

    io.info(f"Reverse DNS: {hostname}")
    result.add("DNS", "Reverse DNS", "info", hostname)


def _check_dnssec(domain: str, result: AuditResult, io: PluginIO) -> None:
    try:
        answers = dns_query(domain, "A")
        ad_flag_present = bool(answers and (answers.response.flags & dns_flags.AD))
        dnskey = dns_query(domain, "DNSKEY")
    except Exception:
        io.warn("DNSSEC: unable to verify")
        result.add("DNS", "DNSSEC", "warn", "Validation error", 0, 5)
        return

    if dnskey and len(dnskey) > 0:
        io.ok(f"DNSSEC: enabled ({len(dnskey)} DNSKEY keys)")
        result.add("DNS", "DNSSEC", "ok", f"{len(dnskey)} keys", 5, 5)
    elif ad_flag_present:
        io.ok("DNSSEC: valid (AD flag present)")
        result.add("DNS", "DNSSEC", "ok", "AD flag set", 5, 5)
    else:
        io.warn("DNSSEC: not detected")
        result.add("DNS", "DNSSEC", "warn", "Not detected", 0, 5)


def _check_caa(domain: str, result: AuditResult, io: PluginIO) -> None:
    caa = dns_query(domain, "CAA")
    if caa:
        records = [str(record) for record in caa]
        io.ok(f"CAA: {', '.join(records)}")
        result.add("DNS", "CAA", "ok", ", ".join(records), 3, 3)
    else:
        io.warn("CAA missing")
        result.add("DNS", "CAA", "warn", "Missing", 0, 3)


def _list_nameservers(domain: str, result: AuditResult, io: PluginIO) -> None:
    ns = dns_query(domain, "NS")
    if not ns:
        return
    servers = [str(record).rstrip(".") for record in ns]
    io.info(f"NS servers: {', '.join(servers)}")
    result.add("DNS", "NS servers", "info", ", ".join(servers))


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    ipv4 = _resolve_ipv4(domain, result, ctx, io)
    if ipv4 is None:
        return

    _resolve_ipv6(domain, result, io)
    _reverse_dns(ipv4, result, io)
    _check_dnssec(domain, result, io)
    _check_caa(domain, result, io)
    _list_nameservers(domain, result, io)


PLUGIN = Plugin(
    name="resolution",
    title="DNS resolution and DNSSEC",
    run=run,
    description="Resolve A/AAAA records and verify DNSSEC / CAA / reverse DNS.",
    requires_dns=False,
    weight=20,
    tags=("dns",),
)
