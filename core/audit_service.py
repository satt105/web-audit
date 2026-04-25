# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Audit orchestration engine.

The engine is responsible for:

1. Running the mandatory *resolution* plugin first (it seeds ``ctx.dns_resolved_ip``
   used by every DNS-dependent plugin downstream).
2. Dispatching the remaining plugins in a thread pool while keeping the
   progress bar up to date.
3. Buffering plugin output so parallel logs never interleave on screen.
4. Collecting everything into an :class:`AuditExecution` that the CLI turns
   into a report.
"""
from __future__ import annotations

import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

from rich.console import Console
from rich.progress import (
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)

from .models import AuditContext, AuditResult
from .plugins import (
    Plugin,
    PluginIO,
    post_dns_plugins,
    pre_dns_plugins,
    resolution_plugin,
)
from .reporting import write_reports

STATUS_RUNNING = "running"
STATUS_COMPLETED = "[OK] completed"
STATUS_SKIPPED = "[--] skipped"
TERMINAL_STATUSES = frozenset({STATUS_COMPLETED, STATUS_SKIPPED})


# -- Progress -----------------------------------------------------------------


@dataclass
class ProgressTracker:
    """Thread-safe progress bar that advances when plugins finish."""

    total_plugins: int
    progress: Optional[Progress] = None
    task_id: Optional[TaskID] = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _completed: int = 0
    _statuses: dict[str, str] = field(default_factory=dict)

    def __enter__(self) -> "ProgressTracker":
        # Always target the real stderr so the progress bar stays visible
        console = Console(file=sys.__stderr__)
        self.progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        )
        self.progress.__enter__()
        self.task_id = self.progress.add_task(
            "[cyan]Running checks...", total=self.total_plugins
        )
        return self

    def __exit__(self, *args) -> None:
        if self.progress is not None:
            self.progress.__exit__(*args)

    def update_plugin(self, plugin_title: str, status: str = STATUS_RUNNING) -> None:
        with self._lock:
            previous = self._statuses.get(plugin_title)
            self._statuses[plugin_title] = status
            if status in TERMINAL_STATUSES and previous not in TERMINAL_STATUSES:
                self._completed += 1
            completed_snapshot = self._completed

        if self.progress is not None and self.task_id is not None:
            description = f"[cyan]{plugin_title}[/] [dim]- {status}"
            self.progress.update(
                self.task_id,
                description=description,
                completed=completed_snapshot,
            )


# -- Execution result ---------------------------------------------------------


@dataclass
class AuditExecution:
    """Outcome of a completed audit."""

    domain: str
    result: AuditResult
    report_paths: List[Path]
    success: bool
    aborted: bool = False

    @property
    def report_path(self) -> Path | None:
        """Return the first generated report (text by convention)."""
        return self.report_paths[0] if self.report_paths else None


# -- Plugin helpers -----------------------------------------------------------


def _run_single_plugin(
    plugin: Plugin,
    domain: str,
    result: AuditResult,
    ctx: AuditContext,
    tracker: ProgressTracker | None,
) -> PluginIO:
    """Execute a plugin while protecting the engine from any failure."""
    if tracker is not None:
        tracker.update_plugin(plugin.title, STATUS_RUNNING)

    plugin_io = PluginIO(plugin.title)
    try:
        plugin.run(domain, result, ctx, plugin_io)
    except Exception as exc:  # pragma: no cover - defensive
        plugin_io.fail(f"Unhandled error: {exc}")
        result.add(
            "Engine",
            plugin.name,
            "fail",
            f"Unhandled error: {exc}",
            0,
            5,
        )

    if tracker is not None:
        tracker.update_plugin(plugin.title, STATUS_COMPLETED)
    return plugin_io


def _execute_plugins_in_parallel(
    plugins: List[Plugin],
    domain: str,
    ctx: AuditContext,
    result: AuditResult,
    tracker: ProgressTracker | None,
    verbose: bool,
) -> None:
    if not plugins:
        return

    outputs: dict[str, PluginIO] = {}
    with ThreadPoolExecutor(max_workers=max(1, ctx.workers)) as pool:
        futures: dict[Future, Plugin] = {
            pool.submit(_run_single_plugin, plugin, domain, result, ctx, tracker): plugin
            for plugin in plugins
        }
        for future in as_completed(futures):
            plugin = futures[future]
            outputs[plugin.name] = future.result()

    if verbose:
        for plugin in sorted(plugins, key=lambda candidate: candidate.weight):
            io = outputs.get(plugin.name)
            if io is not None:
                io.flush()


def _skip_dns_dependent_plugins(
    plugins: Iterable[Plugin],
    result: AuditResult,
    tracker: ProgressTracker | None,
) -> List[Plugin]:
    """Mark DNS-dependent plugins as skipped when resolution failed."""
    runnable: List[Plugin] = []
    for plugin in plugins:
        if plugin.requires_dns:
            result.add(
                plugin.name,
                plugin.name,
                "info",
                "Skipped: DNS resolution failed",
                0,
                0,
            )
            if tracker is not None:
                tracker.update_plugin(plugin.title, STATUS_SKIPPED)
        else:
            runnable.append(plugin)
    return runnable


def _filter_plugins(
    plugins: Iterable[Plugin],
    only: set[str] | None,
    skip: set[str] | None,
) -> List[Plugin]:
    filtered: List[Plugin] = []
    for plugin in plugins:
        if only and plugin.name not in only:
            continue
        if skip and plugin.name in skip:
            continue
        filtered.append(plugin)
    return filtered


def resolve_plugin_selection(
    only: Iterable[str] | None = None,
    skip: Iterable[str] | None = None,
) -> tuple[set[str] | None, set[str] | None, list[str]]:
    """Normalise CLI ``--only`` / ``--skip`` values.

    Returns ``(only, skip, unknown)`` where ``unknown`` lists the plugin
    names that could not be matched to any registered plugin.
    """
    from .plugins import all_plugins

    known = {plugin.name for plugin in all_plugins()}
    normalised_only = {name.strip().lower() for name in (only or []) if name.strip()}
    normalised_skip = {name.strip().lower() for name in (skip or []) if name.strip()}

    unknown = sorted(
        {name for name in (normalised_only | normalised_skip) if name not in known}
    )
    return (
        normalised_only or None,
        normalised_skip or None,
        unknown,
    )


# -- Public entry point -------------------------------------------------------


def _execute(
    domain: str,
    ctx: AuditContext,
    result: AuditResult,
    verbose: bool,
    tracker: ProgressTracker | None,
    only: set[str] | None,
    skip: set[str] | None,
) -> None:
    # Build the parallel batch, honouring the user-supplied filters.
    pre_dns = _filter_plugins(pre_dns_plugins(), only, skip)
    post_dns = _filter_plugins(post_dns_plugins(), only, skip)

    # Resolution must run sequentially: every DNS-dependent plugin
    #   reads ``ctx.dns_resolved_ip``. Force it whenever a post-DNS
    #   plugin is selected, even if the user did not list it explicitly.
    resolution = resolution_plugin()
    needs_resolution = (
        _filter_plugins([resolution], only, skip) != []
        or any(plugin.requires_dns for plugin in post_dns)
    )
    if needs_resolution:
        resolution_io = _run_single_plugin(resolution, domain, result, ctx, tracker)
        if verbose:
            resolution_io.flush()

    dns_ok = ctx.dns_resolved_ip is not None

    if dns_ok:
        runnable_post_dns = post_dns
    else:
        runnable_post_dns = _skip_dns_dependent_plugins(post_dns, result, tracker)

    # Execute the remaining plugins in parallel.
    _execute_plugins_in_parallel(
        pre_dns + runnable_post_dns,
        domain,
        ctx,
        result,
        tracker,
        verbose,
    )


def run_audit(
    domain: str,
    output_dir: Path,
    verbose: bool = False,
    workers: int = 5,
    detect_rate_limit: bool = False,
    show_progress: bool = False,
    only: Iterable[str] | None = None,
    skip: Iterable[str] | None = None,
    formats: Iterable[str] = ("text",),
    operation_timeout: float | None = None,
) -> AuditExecution:
    """Run a complete audit and write the requested reports.

    Parameters
    ----------
    domain:
        Target hostname (already normalised by the CLI).
    output_dir:
        Folder where the generated reports are written.
    verbose:
        When true, plugin output is flushed to stdout after every plugin.
    workers:
        Parallelism used both in the top-level dispatch and inside plugins.
    detect_rate_limit:
        Actively probe the target for rate-limit behaviour.
    show_progress:
        Display a live progress bar (``Rich``) on stderr.
    only / skip:
        Optional plugin filters; names refer to ``Plugin.name`` values.
    formats:
        Iterable of ``"text"`` / ``"json"`` requested output formats.
    operation_timeout:
        Soft upper bound in seconds; the engine stops waiting for new
        plugin completions past this deadline.
    """
    result = AuditResult()
    ctx = AuditContext(
        workers=max(1, workers),
        detect_rate_limit=detect_rate_limit,
        operation_timeout=operation_timeout,
    )

    only_set, skip_set, _ = resolve_plugin_selection(only, skip)

    selected_post_dns = _filter_plugins(post_dns_plugins(), only_set, skip_set)
    resolution_selected = (
        _filter_plugins([resolution_plugin()], only_set, skip_set) != []
        or any(plugin.requires_dns for plugin in selected_post_dns)
    )
    total_plugins = (
        len(_filter_plugins(pre_dns_plugins(), only_set, skip_set))
        + len(selected_post_dns)
        + (1 if resolution_selected else 0)
    )

    tracker = ProgressTracker(total_plugins=total_plugins) if show_progress else None
    aborted = False

    try:
        if tracker is not None:
            tracker.__enter__()
        _execute(domain, ctx, result, verbose, tracker, only_set, skip_set)
    except KeyboardInterrupt:
        aborted = True
    finally:
        if tracker is not None:
            tracker.__exit__(None, None, None)

    report_paths = write_reports(domain, result, output_dir=output_dir, formats=formats)

    return AuditExecution(
        domain=domain,
        result=result,
        report_paths=report_paths,
        success=bool(report_paths) and not aborted,
        aborted=aborted,
    )
