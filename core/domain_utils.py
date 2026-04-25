# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Domain / hostname normalisation helpers.

The CLI deliberately accepts messy user input ("HTTPS://Example.COM/path",
"www.example.com:8443", "Exämple.COM") so these helpers centralise the task
of turning it into a clean, lower-case, ASCII hostname that the rest of the
code can rely on.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Optional

import tldextract as _tldextract


_VALID_LABEL = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$")


def normalise_domain(raw: str) -> Optional[str]:
    """Return a clean, lower-case ASCII hostname, or ``None`` if invalid.

    Accepts URLs, hostnames, IDN names (converted via IDNA), optional
    ports and trailing dots.  IP literals (v4 or v6) are accepted as-is
    because some audits legitimately target raw addresses.
    """
    if not raw:
        return None

    value = raw.strip().strip("\"'")
    if not value:
        return None

    parsed = urllib.parse.urlparse(value if "://" in value else f"//{value}")
    host = parsed.hostname or parsed.path
    if not host:
        return None

    host = host.strip().strip(".").lower()
    if not host:
        return None

    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    # IDN support: normalise to punycode.
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    labels = host.split(".")
    if len(labels) < 2 or not all(_VALID_LABEL.match(label) for label in labels):
        return None

    return host


def registrable_domain(host: str) -> str:
    """Return the eTLD+1 (registrable domain) of ``host``.

    Uses :mod:`tldextract` (correctly handles ``co.uk`` and friends).
    Falls back to the last two labels only if extraction cannot determine
    ``domain`` + ``suffix`` from the input.
    """
    if not host:
        return host

    extracted = _tldextract.extract(host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"

    labels = [part for part in host.split(".") if part]
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return host


def is_private_or_loopback(ip: str) -> bool:
    """Return ``True`` when ``ip`` is private / loopback / link-local."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
    )
