# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Email posture checks: MX, SPF, DKIM, DMARC, MTA-STS."""
from __future__ import annotations

from ..dns_utils import dns_query
from ..domain_utils import normalise_domain, registrable_domain
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "mail",
    "dkim",
    "k1",
    "s1",
    "s2",
    "hostingermail1",
    "hostingermail2",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "fm1",
    "fm2",
    "fm3",
)


def _email_scope(raw_domain: str) -> str:
    """Return the eTLD+1 used when querying SPF / DMARC / etc."""
    normalised = normalise_domain(raw_domain)
    if not normalised:
        return raw_domain.strip().lower().rstrip(".")
    return registrable_domain(normalised)


def _check_mx(domain: str, result: AuditResult, io: PluginIO) -> None:
    records = dns_query(domain, "MX")
    if not records:
        io.info("No MX record")
        result.add("Email", "MX", "info", "Missing", 0, 5)
        return

    sorted_records = sorted(
        (record.preference, str(record.exchange).rstrip(".")) for record in records
    )
    for preference, host in sorted_records:
        io.info(f"MX {preference} -> {host}")
    result.add("Email", "MX", "ok", f"{len(sorted_records)} records", 5, 5)


def _check_spf(domain: str, result: AuditResult, io: PluginIO) -> None:
    records = dns_query(domain, "TXT")
    spf_record: str | None = None
    if records:
        for record in records:
            text = str(record).strip('"')
            if text.startswith("v=spf1"):
                spf_record = text
                break

    if not spf_record:
        io.fail("SPF: missing")
        result.add("Email", "SPF", "fail", "Missing", 0, 5)
        return

    if spf_record.endswith("-all"):
        result.add("Email", "SPF", "ok", "Strict (-all)", 5, 5)
    elif spf_record.endswith("~all"):
        result.add("Email", "SPF", "ok", "Soft (~all)", 4, 5)
    elif spf_record.endswith("?all"):
        result.add("Email", "SPF", "warn", "Neutral (?all)", 2, 5)
    elif "+all" in spf_record:
        result.add("Email", "SPF", "fail", "Open (+all)", 0, 5)
    else:
        result.add("Email", "SPF", "ok", spf_record[:50], 4, 5)


def _check_dkim(domain: str, result: AuditResult, io: PluginIO) -> None:
    found_selectors: list[str] = []

    for selector in DKIM_SELECTORS:
        dkim_host = f"{selector}._domainkey.{domain}"

        txt_records = dns_query(dkim_host, "TXT")
        if txt_records:
            for record in txt_records:
                text = str(record).strip('"')
                if "DKIM" in text.upper() or "k=rsa" in text or "p=" in text:
                    found_selectors.append(selector)
                    break
            continue

        if dns_query(dkim_host, "CNAME"):
            found_selectors.append(f"{selector} (CNAME)")

    if found_selectors:
        io.ok(f"DKIM selectors: {', '.join(found_selectors[:3])}")
        result.add("Email", "DKIM", "ok", ", ".join(found_selectors[:3]), 5, 5)
    else:
        io.fail("DKIM: no known selector found")
        result.add("Email", "DKIM", "fail", "Not found", 0, 5)


def _check_dmarc(domain: str, result: AuditResult, io: PluginIO) -> None:
    records = dns_query(f"_dmarc.{domain}", "TXT")
    dmarc_record: str | None = None
    if records:
        for record in records:
            text = str(record).strip('"')
            if text.startswith("v=DMARC1"):
                dmarc_record = text
                break

    if not dmarc_record:
        io.fail("DMARC: missing")
        result.add("Email", "DMARC", "fail", "Missing", 0, 5)
        return

    if "p=reject" in dmarc_record:
        result.add("Email", "DMARC", "ok", "p=reject", 5, 5)
    elif "p=quarantine" in dmarc_record:
        result.add("Email", "DMARC", "ok", "p=quarantine", 4, 5)
    elif "p=none" in dmarc_record:
        result.add("Email", "DMARC", "warn", "p=none", 2, 5)
    else:
        result.add("Email", "DMARC", "ok", dmarc_record[:50], 4, 5)


def _check_mta_sts(domain: str, result: AuditResult, io: PluginIO) -> None:
    records = dns_query(f"_mta-sts.{domain}", "TXT")
    if records and any("v=STSv1" in str(record) for record in records):
        io.ok("MTA-STS record present")
        result.add("Email", "MTA-STS", "ok", "Present", 3, 3)
    else:
        result.add("Email", "MTA-STS", "info", "Not configured", 0, 3)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    original = normalise_domain(domain) or domain.strip().lower().rstrip(".")
    scope_domain = _email_scope(domain)
    if scope_domain and scope_domain != original:
        io.info(f"Email scope adjusted: {original} -> {scope_domain}")

    _check_mx(scope_domain, result, io)
    _check_spf(scope_domain, result, io)
    _check_dkim(scope_domain, result, io)
    _check_dmarc(scope_domain, result, io)
    _check_mta_sts(scope_domain, result, io)


PLUGIN = Plugin(
    name="email",
    title="Email configuration (SPF, DKIM, DMARC, MTA-STS)",
    run=run,
    description="Verify SPF / DKIM / DMARC / MTA-STS records on the registrable domain.",
    requires_dns=False,
    weight=120,
    tags=("email",),
)
