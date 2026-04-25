# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Central registry of every audit plugin."""
from __future__ import annotations

from . import (
    admin,
    cookies,
    dns_inventory,
    domain,
    email,
    fingerprint,
    headers,
    ports,
    rate_limit,
    redirects,
    resolution,
    subdomains,
    tls,
    waf,
)
from .base import Plugin


def resolution_plugin() -> Plugin:
    """Return the DNS resolution plugin (always runs first)."""
    return resolution.PLUGIN


def pre_dns_plugins() -> list[Plugin]:
    """Plugins that do not need a working A record."""
    return [
        domain.PLUGIN,
        dns_inventory.PLUGIN,
        subdomains.PLUGIN,
        admin.PLUGIN,
        email.PLUGIN,
    ]


def post_dns_plugins() -> list[Plugin]:
    """Plugins that require successful DNS resolution."""
    return [
        tls.PLUGIN,
        headers.PLUGIN,
        redirects.PLUGIN,
        ports.PLUGIN,
        cookies.PLUGIN,
        fingerprint.PLUGIN,
        waf.PLUGIN,
        rate_limit.PLUGIN,
    ]


def all_plugins() -> list[Plugin]:
    """Return every known plugin, resolution first."""
    return [resolution.PLUGIN] + pre_dns_plugins() + post_dns_plugins()


def plugin_names() -> list[str]:
    """Return the internal name of every registered plugin."""
    return [plugin.name for plugin in all_plugins()]
