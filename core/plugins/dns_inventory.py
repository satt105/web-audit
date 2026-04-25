# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""List the DNS record types published by the domain."""
from __future__ import annotations

from ..dns_utils import dns_query
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

INVENTORY_RECORD_TYPES: tuple[str, ...] = (
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "NS",
    "TXT",
    "CAA",
    "SOA",
    "SRV",
    "NAPTR",
    "DNSKEY",
    "DS",
    "TLSA",
)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    found_types = 0

    for record_type in INVENTORY_RECORD_TYPES:
        answers = dns_query(domain, record_type)
        if not answers:
            result.add("DNS", f"Inventory {record_type}", "info", "Missing", 0, 0)
            continue

        values = [str(record).strip() for record in answers]
        preview = ", ".join(values[:4])
        suffix = "" if len(values) <= 4 else f" (+{len(values) - 4})"
        io.info(f"{record_type}: {preview}{suffix}")
        result.add("DNS", f"Inventory {record_type}", "ok", preview[:160], 1, 1)
        found_types += 1

    if found_types >= 4:
        result.add(
            "DNS", "DNS inventory coverage", "ok", f"{found_types} types detected", 5, 5
        )
    elif found_types > 0:
        result.add(
            "DNS",
            "DNS inventory coverage",
            "warn",
            f"{found_types} types detected",
            2,
            5,
        )
    else:
        result.add("DNS", "DNS inventory coverage", "fail", "No DNS type found", 0, 5)


PLUGIN = Plugin(
    name="dns_inventory",
    title="Full DNS inventory",
    run=run,
    description="Enumerate the most common DNS record types for the target.",
    requires_dns=False,
    weight=30,
    tags=("dns",),
)
