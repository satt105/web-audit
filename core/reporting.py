# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Text and JSON report generation."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Iterable, List

from config import APP_COPYRIGHT, APP_VERSION, REPORT_FILENAME_PREFIX

from .models import AuditCheck, AuditResult, compute_grade


# -- Formatting helpers ------------------------------------------------------


def _safe_domain_component(domain: str) -> str:
    """Sanitise a domain for use in a filename."""
    return (
        domain.replace(".", "_").replace("/", "_").replace("\\", "_").replace(":", "_")
    )


_STATUS_ORDER = {"fail": 0, "warn": 1, "info": 2, "ok": 3}


def _status_rank(status: str) -> int:
    return _STATUS_ORDER.get(status.lower(), 4)


def _truncate(text: str, max_length: int = 220) -> str:
    clean = text.strip()
    if len(clean) <= max_length:
        return clean
    return clean[: max_length - 3].rstrip() + "..."


_STATUS_LABEL = {
    "fail": "CRITICAL",
    "warn": "WARNING",
    "info": "INFO",
    "ok": "OK",
}


def _status_label(status: str) -> str:
    return _STATUS_LABEL.get(status.lower(), status.upper())


def _humanise_detail(check_name: str, detail: str) -> str:
    """Turn the free-form ``detail`` string into a readable one-liner."""
    if not detail:
        return "No additional detail was returned by the scan."

    if "fingerprinting" in check_name.lower():
        signals: list[str] = []
        for part in detail.split("|"):
            fragment = part.strip()
            if not fragment:
                continue
            if ":" in fragment:
                key, value = (side.strip() for side in fragment.split(":", 1))
                signals.append(f"{key}: {value}")
            else:
                signals.append(fragment)
        if signals:
            return _truncate("; ".join(signals))

    return _truncate(detail)


def _priority_checks(result: AuditResult) -> list[AuditCheck]:
    """Return the most severe check per name, ordered from worst to best."""
    per_name: dict[str, AuditCheck] = {}
    for check in result.checks:
        if check.status not in ("fail", "warn"):
            continue
        current = per_name.get(check.name)
        if current is None or _status_rank(check.status) < _status_rank(current.status):
            per_name[check.name] = check

    return sorted(
        per_name.values(),
        key=lambda item: (_status_rank(item.status), -item.max_points, item.name),
    )


# -- Text report -------------------------------------------------------------


def _build_text_report(report_path: Path, domain: str, result: AuditResult) -> None:
    grade = compute_grade(result.score, result.max_score)
    now = datetime.datetime.now()
    category_counts = result.status_counts_by_category()
    grouped_checks = result.checks_by_category()
    global_counts = result.status_counts()

    lines: list[str] = []
    lines.append("=====================================================")
    lines.append(f"SECURITY AUDIT - {domain}")
    lines.append(f"Date: {now.strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=====================================================")
    lines.append("")

    lines.append("=== BLOCK 1: SUMMARY ===")
    lines.extend(
        [
            f"Version: {APP_VERSION}",
            f"Score: {result.score}/{result.max_score}",
            f"Grade: {grade.letter}",
            f"Percentage: {grade.percentage}%",
            (
                "Statuses: "
                f"ok={global_counts['ok']} "
                f"warn={global_counts['warn']} "
                f"fail={global_counts['fail']} "
                f"info={global_counts['info']}"
            ),
        ],
    )
    lines.append("")

    lines.append("=== BLOCK 2: CATEGORY OVERVIEW ===")
    if category_counts:
        for category, counts in sorted(category_counts.items()):
            lines.append(
                f"{category}: "
                f"ok={counts['ok']} warn={counts['warn']} "
                f"fail={counts['fail']} info={counts['info']}"
            )
    else:
        lines.append("No categories available")
    lines.append("")

    lines.append("=== BLOCK 3: CHECK DETAILS ===")
    if grouped_checks:
        for category, checks in sorted(grouped_checks.items()):
            lines.append(f"--- {category} ---")
            ordered = sorted(
                checks,
                key=lambda item: (
                    _status_rank(item.status),
                    -item.max_points,
                    item.name.lower(),
                ),
            )
            for check in ordered:
                lines.append(
                    f"[{_status_label(check.status)}] {check.name} "
                    f"({check.points}/{check.max_points})"
                )
                lines.append(
                    f"  detail: {_truncate(_humanise_detail(check.name, check.detail), 320)}"
                )
            lines.append("")
    else:
        lines.append("No checks available")
        lines.append("")

    lines.append("=== BLOCK 4: PRIORITY ACTION PLAN ===")
    priority = _priority_checks(result)
    if priority:
        for index, check in enumerate(priority[:15], start=1):
            lines.append(
                f"{index}. [{_status_label(check.status)}] {check.name} "
                f"({check.points}/{check.max_points})"
            )
            lines.append(
                f"   observation: "
                f"{_truncate(_humanise_detail(check.name, check.detail), 280)}"
            )
    else:
        lines.append("No critical priority identified")
    lines.append("")

    lines.append(APP_COPYRIGHT)
    lines.append("=====================================================")
    lines.append(
        f"AUDIT COMPLETED - {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    lines.append("=====================================================")
    lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")


# -- JSON report -------------------------------------------------------------


def _build_json_report(report_path: Path, domain: str, result: AuditResult) -> None:
    grade = compute_grade(result.score, result.max_score)
    payload = {
        "domain": domain,
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "version": APP_VERSION,
        "score": {
            "points": result.score,
            "max": result.max_score,
            "percentage": grade.percentage,
            "letter": grade.letter,
        },
        "status_counts": result.status_counts(),
        "status_counts_by_category": result.status_counts_by_category(),
        "checks": [
            {
                "category": check.category,
                "name": check.name,
                "status": check.status,
                "detail": check.detail,
                "points": check.points,
                "max_points": check.max_points,
            }
            for check in result.iter_checks()
        ],
    }
    report_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


# -- Public API --------------------------------------------------------------


VALID_FORMATS: tuple[str, ...] = ("text", "json")


def write_reports(
    domain: str,
    result: AuditResult,
    output_dir: Path | None = None,
    formats: Iterable[str] = ("text",),
) -> List[Path]:
    """Generate every requested report and return the paths that were written."""
    destination = output_dir or Path.cwd()
    destination.mkdir(parents=True, exist_ok=True)
    base_name = f"{REPORT_FILENAME_PREFIX}_{_safe_domain_component(domain)}"

    # Normalise requested formats while preserving insertion order.
    wanted: list[str] = []
    seen: set[str] = set()
    for fmt in formats:
        key = fmt.lower().strip()
        if key in VALID_FORMATS and key not in seen:
            wanted.append(key)
            seen.add(key)
    if not wanted:
        wanted = ["text"]

    generated: List[Path] = []
    for fmt in wanted:
        if fmt == "text":
            path = destination / f"{base_name}.txt"
            try:
                _build_text_report(path, domain, result)
                generated.append(path)
            except OSError:
                continue
        elif fmt == "json":
            path = destination / f"{base_name}.json"
            try:
                _build_json_report(path, domain, result)
                generated.append(path)
            except OSError:
                continue
    return generated
