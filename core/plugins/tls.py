# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Verify the TLS handshake, protocol, cipher and certificate validity."""
from __future__ import annotations

import datetime
import socket
import ssl
import warnings

from ..models import AuditContext, AuditResult
from .base import Plugin, PluginIO

WEAK_CIPHER_MARKERS: tuple[str, ...] = ("RC4", "3DES", "DES", "MD5", "NULL", "EXPORT")


def _verify_certificate(cert: dict, result: AuditResult, io: PluginIO) -> None:
    not_after = cert.get("notAfter", "")
    if not_after:
        expiration = datetime.datetime.strptime(str(not_after), "%b %d %H:%M:%S %Y %Z")
        now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        days_remaining = (expiration - now_utc).days
        if days_remaining > 30:
            result.add(
                "SSL", "Certificate validity", "ok", f"{days_remaining} days", 10, 10
            )
        elif days_remaining > 0:
            result.add(
                "SSL", "Certificate validity", "warn", f"{days_remaining} days", 5, 10
            )
        else:
            result.add("SSL", "Certificate validity", "fail", "Expired", 0, 10)

    issuer_attributes: dict[str, str] = {}
    for attribute in cert.get("issuer", []):
        if attribute and isinstance(attribute[0], tuple) and len(attribute[0]) == 2:
            key, value = attribute[0]
            issuer_attributes[str(key)] = str(value)

    issuer_name = issuer_attributes.get(
        "organizationName", issuer_attributes.get("commonName", "Unknown")
    )
    io.info(f"Issuer: {issuer_name}")
    result.add("SSL", "Issuer", "info", issuer_name)


def _check_legacy_tls_rejection(domain: str, result: AuditResult, io: PluginIO) -> None:
    """Ensure the server rejects deprecated TLS versions."""
    for protocol_label, version in (
        ("TLSv1.0", ssl.TLSVersion.TLSv1),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ):
        accepted = False
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = version
                context.maximum_version = version
            with socket.create_connection((domain, 443), timeout=5) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=domain):
                    accepted = True
        except Exception:
            accepted = False

        if accepted:
            io.fail(f"{protocol_label} still accepted")
            result.add("SSL", f"Refusal {protocol_label}", "fail", "Accepted", 0, 5)
        else:
            io.ok(f"{protocol_label} correctly rejected")
            result.add("SSL", f"Refusal {protocol_label}", "ok", "Rejected", 5, 5)


def run(domain: str, result: AuditResult, ctx: AuditContext, io: PluginIO) -> None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=10) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
                certificate = tls_socket.getpeercert() or {}
                protocol = tls_socket.version()
                cipher = tls_socket.cipher()

                io.ok("SSL connection successful")
                io.info(f"Protocol: {protocol}")

                if protocol == "TLSv1.3":
                    result.add("SSL", "Protocol", "ok", protocol, 10, 10)
                elif protocol == "TLSv1.2":
                    result.add("SSL", "Protocol", "ok", protocol, 8, 10)
                else:
                    result.add("SSL", "Protocol", "fail", str(protocol), 0, 10)

                cipher_name = cipher[0] if cipher else "Unknown"
                io.info(f"Cipher: {cipher_name}")
                result.add("SSL", "Cipher", "info", cipher_name)

                upper_cipher = cipher_name.upper() if cipher_name else ""
                if any(marker in upper_cipher for marker in WEAK_CIPHER_MARKERS):
                    result.add("SSL", "Weak ciphers", "fail", cipher_name, 0, 10)
                elif "CBC" in upper_cipher and protocol == "TLSv1.2":
                    result.add("SSL", "Weak ciphers", "warn", cipher_name, 5, 10)
                else:
                    result.add("SSL", "Weak ciphers", "ok", cipher_name, 10, 10)

                _verify_certificate(certificate, result, io)
    except ssl.SSLCertVerificationError as exc:
        io.fail(f"SSL certificate error: {exc}")
        result.add("SSL", "Certificate", "fail", str(exc), 0, 10)
        return
    except (ConnectionRefusedError, socket.timeout, OSError) as exc:
        io.fail(f"SSL connection failed: {exc}")
        result.add("SSL", "Connection", "fail", str(exc), 0, 10)
        return

    _check_legacy_tls_rejection(domain, result, io)


PLUGIN = Plugin(
    name="tls",
    title="SSL and TLS",
    run=run,
    description="Verify TLS protocol, cipher, certificate and legacy-protocol rejection.",
    requires_dns=True,
    weight=70,
    tags=("tls",),
)
