# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Domain intelligence plugin.

Combines WHOIS lookup, a minimal basic-DNS sanity check, a lightweight
Wayback Machine historical footprint probe and a direct local TLS
certificate fetch.
"""

from __future__ import annotations

import datetime
import json
import socket
import ssl
import urllib.parse
import urllib.request
from typing import Any, TypedDict

from cryptography import x509
from cryptography.x509.oid import NameOID

from config import USER_AGENT

from ..dns_utils import dns_query
from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

import whois as whois_lib


class CertificateInfo(TypedDict):
    """Minimal certificate metadata extracted from a live TLS handshake."""

    cn: str
    san_list: list[str]
    not_before: datetime.datetime
    not_after: datetime.datetime


# -- Generic helpers ---------------------------------------------------------


def _to_text(value: str | bytes | Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    return str(value).strip()


def _first_text(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        for item in value:
            text = _first_text(item)
            if text:
                return text
        return ""
    if value is None:
        return ""
    return str(value).strip()


def _first_datetime(value: Any) -> datetime.datetime | None:
    if isinstance(value, (list, tuple, set)):
        for item in value:
            dt_value = _first_datetime(item)
            if dt_value is not None:
                return dt_value
        return None
    if isinstance(value, datetime.datetime):
        if value.tzinfo is not None:
            return value.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return value
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day)
    return None


def _fetch_json(url: str, timeout: int = 10) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read()
    return json.loads(payload.decode("utf-8", errors="replace"))


# -- Local TLS certificate fetch --------------------------------------------


def _fetch_certificate(
    domain: str, port: int = 443, timeout: int = 10
) -> CertificateInfo | None:
    """Retrieve certificate metadata even when certificate trust is broken."""
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
                cert_der = tls_socket.getpeercert(binary_form=True)
        if cert_der is None:
            return None

        certificate = x509.load_der_x509_certificate(cert_der)
    except (ssl.SSLError, OSError, ValueError):
        return None

    common_name = ""
    try:
        common_name = _to_text(
            certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        )
    except Exception:
        pass

    san_list: list[str] = []
    try:
        san_extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        san_list = [
            _to_text(entry)
            for entry in san_extension.value.get_values_for_type(x509.DNSName)
        ]
    except Exception:
        pass

    not_before = getattr(certificate, "not_valid_before_utc", None)
    not_after = getattr(certificate, "not_valid_after_utc", None)
    if not_before is None:
        not_before = certificate.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    if not_after is None:
        not_after = certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)

    if not_before is None or not_after is None:
        return None

    return {
        "cn": common_name,
        "san_list": [entry for entry in san_list if entry],
        "not_before": not_before,
        "not_after": not_after,
    }


def _days_until(target_date: datetime.datetime | None) -> int | None:
    if target_date is None:
        return None
    now = datetime.datetime.now(datetime.timezone.utc)
    return (target_date - now).days


# -- WHOIS -------------------------------------------------------------------


def _run_whois(domain: str, result: AuditResult, io: PluginIO) -> None:
    try:
        data = whois_lib.whois(domain)
    except Exception as exc:
        io.warn(f"WHOIS: check failed ({exc})")
        result.add("Domain", "WHOIS", "warn", str(exc), 0, 10)
        return

    domain_name = _first_text(getattr(data, "domain_name", ""))
    registrar = _first_text(getattr(data, "registrar", ""))
    creation = _first_datetime(getattr(data, "creation_date", None))
    expiration = _first_datetime(getattr(data, "expiration_date", None))

    if not domain_name:
        io.warn("WHOIS: incomplete response")
        result.add("Domain", "WHOIS", "warn", "Incomplete WHOIS response", 0, 10)
        return

    summary = []
    if registrar:
        summary.append(f"Registrar: {registrar}")
    if creation:
        summary.append(f"Creation: {creation.date().isoformat()}")
    if expiration:
        summary.append(f"Expiration: {expiration.date().isoformat()}")

    io.ok("WHOIS: data found")
    result.add(
        "Domain",
        "WHOIS",
        "ok",
        " | ".join(summary) if summary else "WHOIS data available",
        10,
        10,
    )

    if expiration is None:
        result.add(
            "Domain", "Domain expiration", "info", "Expiration date unavailable", 0, 5
        )
        return

    expiration_utc = (
        expiration
        if expiration.tzinfo is not None
        else expiration.replace(tzinfo=datetime.timezone.utc)
    )
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    days_remaining = (expiration_utc - now_utc).days
    if days_remaining > 30:
        result.add(
            "Domain",
            "Domain expiration",
            "ok",
            f"{days_remaining} days remaining",
            5,
            5,
        )
    elif days_remaining >= 0:
        result.add(
            "Domain",
            "Domain expiration",
            "warn",
            f"{days_remaining} days remaining",
            2,
            5,
        )
    else:
        result.add("Domain", "Domain expiration", "fail", "Domain expired", 0, 5)


# -- OSINT -------------------------------------------------------------------


def _run_osint(domain: str, result: AuditResult, io: PluginIO) -> None:
    encoded = urllib.parse.quote(domain, safe="")
    try:
        payload = _fetch_json(
            (
                f"https://web.archive.org/cdx/search/cdx?url={encoded}/*"
                "&output=json&fl=timestamp&limit=6"
            ),
            timeout=15,
        )
        snapshots = len(payload) - 1 if isinstance(payload, list) and payload else 0
    except Exception:
        io.info("OSINT Wayback: unavailable")
        result.add("Domain", "OSINT - Wayback", "info", "Unavailable", 0, 2)
        _run_local_ssl_check(domain, result, io)
        return

    if snapshots > 0:
        io.info(f"OSINT Wayback: {snapshots} snapshot(s)")
        result.add(
            "Domain",
            "OSINT - Wayback",
            "info",
            f"{snapshots} snapshot(s) found",
            2,
            2,
        )
    else:
        io.info("OSINT Wayback: no snapshot")
        result.add("Domain", "OSINT - Wayback", "info", "No snapshot", 0, 2)

    _run_local_ssl_check(domain, result, io)


# -- Local TLS certificate check --------------------------------------------


def _run_local_ssl_check(domain: str, result: AuditResult, io: PluginIO) -> None:
    cert = _fetch_certificate(domain)
    if cert is None:
        io.info("SSL Certificate (local): unavailable")
        result.add("Domain", "SSL Certificate (local)", "info", "Unavailable", 0, 3)
        return

    common_name = str(cert.get("cn") or "")
    san_list = list(cert.get("san_list") or [])
    not_after = cert["not_after"]
    days_remaining = _days_until(not_after)

    preview_names: list[str] = []
    seen: set[str] = set()
    for name in [common_name, *san_list]:
        if not name or name in seen:
            continue
        seen.add(name)
        preview_names.append(name)
        if len(preview_names) >= 4:
            break

    if days_remaining is None:
        io.warn("SSL Certificate (local): expiration unavailable")
        detail = (
            f"Expiration unavailable | Names: {', '.join(preview_names)}"
            if preview_names
            else "Expiration unavailable"
        )
        result.add("Domain", "SSL Certificate (local)", "warn", detail, 1, 3)
        return

    base_detail = f"{days_remaining} day(s) remaining"
    if preview_names:
        base_detail = f"{base_detail} | Names: {', '.join(preview_names)}"

    if days_remaining > 30:
        io.ok(f"SSL Certificate (local): valid ({days_remaining} day(s) remaining)")
        result.add("Domain", "SSL Certificate (local)", "ok", base_detail, 3, 3)
    elif days_remaining >= 0:
        io.warn(f"SSL Certificate (local): expiring soon ({days_remaining} day(s))")
        result.add("Domain", "SSL Certificate (local)", "warn", base_detail, 1, 3)
    else:
        io.fail(f"SSL Certificate (local): expired ({days_remaining} day(s))")
        result.add("Domain", "SSL Certificate (local)", "fail", base_detail, 0, 3)


# -- Basic DNS ---------------------------------------------------------------


def _run_basic_dns(domain: str, result: AuditResult, io: PluginIO) -> None:
    try:
        ipv4 = socket.gethostbyname(domain)
        io.ok(f"Basic DNS (A): {ipv4}")
        result.add("Domain", "Basic DNS (A)", "ok", ipv4, 5, 5)
    except socket.gaierror as exc:
        io.fail(f"Basic DNS (A): failure ({exc})")
        result.add("Domain", "Basic DNS (A)", "fail", str(exc), 0, 5)

    ns_records = dns_query(domain, "NS")
    if ns_records:
        servers = sorted({str(record).rstrip(".") for record in ns_records})
        io.info(f"Basic DNS (NS): {', '.join(servers[:4])}")
        result.add(
            "Domain",
            "Basic DNS (NS)",
            "ok",
            ", ".join(servers[:6]),
            3,
            3,
        )
    else:
        io.warn("Basic DNS (NS): no records")
        result.add("Domain", "Basic DNS (NS)", "warn", "Missing", 0, 3)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    _run_whois(domain, result, io)
    _run_basic_dns(domain, result, io)
    _run_osint(domain, result, io)


PLUGIN = Plugin(
    name="domain",
    title="Domain intelligence (WHOIS, DNS, OSINT, local SSL)",
    run=run,
    description="WHOIS, basic DNS, Wayback history and local TLS certificate preview.",
    requires_dns=False,
    weight=10,
    tags=("domain", "osint"),
)
