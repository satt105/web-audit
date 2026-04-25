# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Data models for audit findings, scoring and grading.

Everything the engine produces during an audit is expressed through the
classes defined here:

* :class:`AuditCheck` — a single graded finding with a status and points.
* :class:`AuditResult` — the thread-safe aggregator that plugins append to.
* :class:`AuditContext` — per-run configuration shared with every plugin.
* :class:`Grade` / :func:`compute_grade` — final letter grade calculation.
"""
from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Literal

CheckStatus = Literal["ok", "warn", "fail", "info"]

ALL_STATUSES: tuple[CheckStatus, ...] = ("ok", "warn", "fail", "info")


@dataclass
class AuditCheck:
    """A single graded item produced by a plugin."""

    category: str
    name: str
    status: CheckStatus
    detail: str = ""
    points: int = 0
    max_points: int = 0


@dataclass
class Grade:
    """Final letter grade computed from the audit score."""

    letter: str
    percentage: int


_GRADE_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (90, "A+"),
    (80, "A"),
    (70, "B"),
    (60, "C"),
    (45, "D"),
    (30, "E"),
)


def compute_grade(score: int, max_score: int) -> Grade:
    """Return the letter grade matching the given score ratio.

    A ``max_score`` of zero is treated as 1 to avoid division errors when the
    audit produces no graded findings at all.
    """
    percentage = int((score / max(max_score, 1)) * 100)
    letter = next(
        (letter for threshold, letter in _GRADE_THRESHOLDS if percentage >= threshold),
        "F",
    )
    return Grade(letter=letter, percentage=percentage)


def grade_color(percentage: int) -> str:
    """Return a Rich-compatible colour tag that matches a percentage."""
    if percentage >= 80:
        return "green"
    if percentage >= 60:
        return "yellow"
    return "red"


@dataclass
class AuditResult:
    """Thread-safe collection of checks produced by an audit run."""

    checks: List[AuditCheck] = field(default_factory=list)
    score: int = 0
    max_score: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(
        self,
        category: str,
        name: str,
        status: CheckStatus,
        detail: str = "",
        points: int = 0,
        max_points: int = 0,
    ) -> None:
        """Append a new check and atomically update the running totals."""
        with self._lock:
            self.checks.append(
                AuditCheck(category, name, status, detail, points, max_points)
            )
            self.score += points
            self.max_score += max_points

    def checks_by_category(self) -> Dict[str, List[AuditCheck]]:
        """Group all checks by their category name."""
        grouped: Dict[str, List[AuditCheck]] = defaultdict(list)
        for check in self.checks:
            grouped[check.category].append(check)
        return dict(grouped)

    def status_counts(self) -> Dict[str, int]:
        """Return a ``{status: count}`` dict covering every status value."""
        counts: Dict[str, int] = {status: 0 for status in ALL_STATUSES}
        for check in self.checks:
            counts[check.status] = counts.get(check.status, 0) + 1
        return counts

    def status_counts_by_category(self) -> Dict[str, Dict[str, int]]:
        """Return ``{category: {status: count}}`` for every category."""
        counts: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {status: 0 for status in ALL_STATUSES}
        )
        for check in self.checks:
            counts[check.category][check.status] += 1
        return dict(counts)

    def iter_checks(self) -> Iterable[AuditCheck]:
        """Iterate over checks in insertion order (thread-safe snapshot)."""
        with self._lock:
            return list(self.checks)


@dataclass
class AuditContext:
    """Per-run configuration shared with every plugin."""

    workers: int = 5
    detect_rate_limit: bool = False
    dns_resolved_ip: str | None = None
    operation_timeout: float | None = None
