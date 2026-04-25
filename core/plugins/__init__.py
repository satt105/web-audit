# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Audit plugin package.

Import paths kept intentionally simple so that Nuitka's ``--follow-imports``
picks up every submodule without additional directives.
"""
from __future__ import annotations

from .base import Plugin, PluginIO
from .registry import (
    all_plugins,
    plugin_names,
    post_dns_plugins,
    pre_dns_plugins,
    resolution_plugin,
)

__all__ = [
    "Plugin",
    "PluginIO",
    "all_plugins",
    "plugin_names",
    "pre_dns_plugins",
    "post_dns_plugins",
    "resolution_plugin",
]
