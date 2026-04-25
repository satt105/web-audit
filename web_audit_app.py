# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Command-line entry point for the Web Audit tool.

The module is deliberately flat so that Nuitka's ``--follow-imports`` finds
the whole dependency tree without extra directives.  It takes care of:

* parsing and validating CLI arguments,
* rendering the configuration / result banners with Rich,
* calling :func:`core.audit_service.run_audit` and translating the outcome
  into a meaningful process exit code.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path
from typing import List, Sequence

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from config import APP_COPYRIGHT, APP_DESCRIPTION, APP_VERSION, PROJECT_NAME
from core.audit_service import AuditExecution, resolve_plugin_selection, run_audit
from core.domain_utils import normalise_domain
from core.models import compute_grade, grade_color
from core.plugins import all_plugins
from core.reporting import VALID_FORMATS

EXIT_OK = 0
EXIT_AUDIT_FAILED = 1
EXIT_INVALID_ARGS = 2
EXIT_ABORTED = 130


# -- Argument parsing --------------------------------------------------------


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-audit",
        description=APP_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  web-audit example.com\n"
            "  web-audit example.com -o ./reports --format both\n"
            "  web-audit example.com --only tls,headers,email\n"
            "  web-audit example.com --skip subdomains --workers 10\n"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {APP_VERSION}",
        help="Show application version and exit.",
    )
    parser.add_argument(
        "--list-plugins",
        action="store_true",
        help="List every available plugin and exit.",
    )
    parser.add_argument(
        "domain",
        nargs="?",
        help="Target domain to audit (for example: example.com).",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=None,
        help=(
            "Folder where the generated report(s) will be written. "
            "If omitted, reports are saved next to the executable."
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show the full output of each plugin as soon as it finishes.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress banners and progress bar (prints only the report path).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=5,
        help="Number of parallel workers used by the engine (default: 5).",
    )
    parser.add_argument(
        "--detect-rate-limit",
        action="store_true",
        help=(
            "Actively probe the target to detect rate-limiting. "
            "Sends a short burst of requests - authorised targets only."
        ),
    )
    parser.add_argument(
        "--only",
        default="",
        help=(
            "Comma-separated list of plugin names to run exclusively. "
            "Use --list-plugins to see every available name."
        ),
    )
    parser.add_argument(
        "--skip",
        default="",
        help="Comma-separated list of plugin names to skip.",
    )
    parser.add_argument(
        "--format",
        choices=list(VALID_FORMATS) + ["both"],
        default="text",
        help="Report format to generate (default: text).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour output (respected by Rich as well).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Soft upper bound (seconds) for the full audit run.",
    )
    return parser


# -- CLI helpers -------------------------------------------------------------


def _default_output_dir() -> Path:
    """Return the folder next to the launched script / binary."""
    return Path(sys.argv[0]).resolve().parent


def _parse_csv_list(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _resolve_formats(raw: str) -> list[str]:
    if raw == "both":
        return ["text", "json"]
    return [raw]


def _configure_color(no_color: bool) -> None:
    """Honour the ``--no-color`` flag across Rich and plain ANSI."""
    if no_color:
        os.environ["NO_COLOR"] = "1"
        os.environ["TERM"] = "dumb"


def _kv_line(label: str, value: str, value_style: str = "cyan") -> Text:
    line = Text()
    line.append(f"{label:<22}", style="bold white")
    line.append(value, style=value_style)
    return line


def _configuration_panel(
    domain: str,
    output_dir: Path,
    workers: int,
    detect_rate_limit: bool,
    formats: list[str],
    only: list[str],
    skip: list[str],
) -> Panel:
    lines: List[Text] = [
        _kv_line("Target", domain),
        _kv_line("Output", str(output_dir.resolve())),
        _kv_line("Workers", str(workers)),
        _kv_line("Formats", ", ".join(formats)),
        _kv_line(
            "Rate-limit probe",
            "Enabled" if detect_rate_limit else "Disabled",
            "yellow" if detect_rate_limit else "dim",
        ),
    ]
    if only:
        lines.append(_kv_line("Only", ", ".join(only), "yellow"))
    if skip:
        lines.append(_kv_line("Skip", ", ".join(skip), "yellow"))

    return Panel(
        Group(*lines),
        title="[bold]Configuration[/]",
        border_style="cyan",
        expand=False,
        padding=(0, 2),
    )


def _results_panel(execution: AuditExecution) -> Panel:
    grade = compute_grade(execution.result.score, execution.result.max_score)
    counts = execution.result.status_counts()

    lines: List[Text] = [
        _kv_line("Score", f"{execution.result.score}/{execution.result.max_score}"),
        _kv_line("Percentage", f"{grade.percentage}%"),
        _kv_line("Grade", grade.letter, f"bold {grade_color(grade.percentage)}"),
        Text(""),
        _kv_line("Passed", str(counts["ok"]), "green"),
        _kv_line("Warnings", str(counts["warn"]), "yellow"),
        _kv_line("Failed", str(counts["fail"]), "red"),
        _kv_line("Info", str(counts["info"]), "cyan"),
    ]

    return Panel(
        Group(*lines),
        title="[bold]Results[/]",
        border_style="bright_blue",
        expand=False,
        padding=(0, 2),
    )


def _print_plugin_list(console: Console) -> None:
    """Pretty-print every registered plugin."""
    print(f"{PROJECT_NAME} - Registered plugins")
    print()
    for plugin in all_plugins():
        flags: list[str] = []
        if plugin.requires_dns:
            flags.append("requires-dns")
        if plugin.tags:
            flags.extend(plugin.tags)
        flag_text = f" [dim]({', '.join(flags)})[/]" if flags else ""
        print(
            f"  {plugin.name:<14} {plugin.title}{(' (' + ', '.join(flags) + ')') if flags else ''}"
        )
        if plugin.description:
            print(f"    {plugin.description}")


# -- Signal handling ---------------------------------------------------------


def _install_signal_handlers() -> None:
    """Make Ctrl+C shut down cleanly on all supported platforms."""

    def _handler(signum, frame):  # noqa: ANN001 - argparse signal signature
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGINT, _handler)
    except (ValueError, OSError):
        pass


# -- Main --------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    _configure_color(args.no_color)
    console = Console(
        no_color=args.no_color,
        stderr=False,
        highlight=False,
    )

    if args.list_plugins:
        _print_plugin_list(console)
        return EXIT_OK

    if not args.domain:
        parser.error(
            "A target domain is required (use --list-plugins to list plugins)."
        )

    normalised_domain = normalise_domain(args.domain)
    if not normalised_domain:
        parser.error(f"Invalid target domain: {args.domain!r}")

    if args.workers < 1:
        parser.error("--workers must be >= 1.")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be a positive number.")
    if args.verbose and args.quiet:
        parser.error("--verbose and --quiet are mutually exclusive.")

    only_list = _parse_csv_list(args.only)
    skip_list = _parse_csv_list(args.skip)
    _, _, unknown_selection = resolve_plugin_selection(only_list, skip_list)
    if unknown_selection:
        parser.error(
            "Unknown plugin name(s): "
            f"{', '.join(unknown_selection)}. Use --list-plugins to list them."
        )

    formats = _resolve_formats(args.format)
    output_dir = args.output_dir or _default_output_dir()

    if not args.quiet:
        console.print(
            Align.center(
                Panel(
                    f"[bold cyan]{PROJECT_NAME}[/]\n[dim]v{APP_VERSION}[/]",
                    border_style="cyan",
                    expand=False,
                    padding=(0, 3),
                )
            )
        )
        console.print(
            Align.center(
                _configuration_panel(
                    normalised_domain,
                    output_dir,
                    args.workers,
                    args.detect_rate_limit,
                    formats,
                    only_list,
                    skip_list,
                )
            )
        )
        console.print("\n[cyan]Starting audit...[/]\n")

    _install_signal_handlers()

    try:
        execution = run_audit(
            normalised_domain,
            output_dir=output_dir,
            verbose=args.verbose,
            workers=args.workers,
            detect_rate_limit=args.detect_rate_limit,
            show_progress=not args.quiet,
            only=only_list or None,
            skip=skip_list or None,
            formats=formats,
            operation_timeout=args.timeout,
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Audit aborted by user.[/]")
        return EXIT_ABORTED

    if execution.aborted:
        console.print("\n[yellow]Audit aborted before completion.[/]")

    if not args.quiet:
        console.print()
        console.print(Align.center(_results_panel(execution)))

    if execution.report_paths:
        for path in execution.report_paths:
            console.print(f"[+] [green]Report generated:[/] [cyan]{path}[/]")
    else:
        console.print("[-] [red]Unable to generate the requested report(s).[/]")

    if not args.quiet:
        console.print(f"\n[dim]{APP_COPYRIGHT}[/]")

    if execution.aborted:
        return EXIT_ABORTED
    return EXIT_OK if execution.success else EXIT_AUDIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
