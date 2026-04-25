# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Plugin interface shared by every audit module.

Every audit plugin exposes a ``PLUGIN`` module-level constant that the
registry collects.  Plugins communicate with the user through a
:class:`PluginIO` instance: it buffers lines so that output from
parallel plugins never interleaves.  Structured data lands in the
:class:`AuditResult` passed alongside.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List

from ..models import AuditContext, AuditResult

# ANSI colour codes used when plugin output is flushed to a real terminal.
_BOLD = "\033[1m"
_RESET = "\033[0m"
_STATUS_ICONS = {
    "ok": "\033[92m[OK]\033[0m",
    "warn": "\033[93m[WARN]\033[0m",
    "fail": "\033[91m[FAIL]\033[0m",
    "info": "\033[94m[INFO]\033[0m",
}


class PluginIO:
    """Buffered log sink so that parallel plugin output stays grouped."""

    __slots__ = ("title", "lines")

    def __init__(self, title: str) -> None:
        self.title = title
        self.lines: List[str] = []

    def ok(self, message: str) -> None:
        self.lines.append(f"  {_STATUS_ICONS['ok']} {message}")

    def warn(self, message: str) -> None:
        self.lines.append(f"  {_STATUS_ICONS['warn']} {message}")

    def fail(self, message: str) -> None:
        self.lines.append(f"  {_STATUS_ICONS['fail']} {message}")

    def info(self, message: str) -> None:
        self.lines.append(f"  {_STATUS_ICONS['info']} {message}")

    def raw(self, line: str) -> None:
        self.lines.append(line)

    def flush(self) -> None:
        """Write the buffered lines to stdout as a labelled block."""
        border = "=" * 60
        print(f"\n{_BOLD}{border}{_RESET}")
        print(f"{_BOLD}  {self.title}{_RESET}")
        print(f"{_BOLD}{border}{_RESET}\n")
        for line in self.lines:
            print(line)


PluginCallable = Callable[[str, AuditResult, AuditContext, PluginIO], None]


@dataclass
class Plugin:
    """Registered plugin descriptor."""

    name: str
    title: str
    run: PluginCallable
    description: str = ""
    requires_dns: bool = False
    weight: int = 0
    tags: tuple[str, ...] = field(default_factory=tuple)
