"""`scori tui` — an interactive terminal dashboard over one scan's friction
results, instead of only static table/JSON/HTML output.

Built on stdlib `curses`, not a new dependency — every feature in the
v2.8.0-v2.18.0 push added zero new runtime dependencies, and this project's
`pyproject.toml` makes no explicit Windows-support claim (no `Operating
System ::` classifier, no `windows-curses` dependency), so a dependency-free
choice that happens not to work on Windows without a separately-installed
package is defensible here; `_cmd_tui` in `__main__.py` catches the
`ImportError` that import produces on a platform without it and prints a
clear message rather than crashing.

This is a snapshot view of one scan's results — there is no `--watch`-style
live refresh; re-run `scori tui` to refresh. "Trigger updates interactively"
(the approved scope) reuses `__main__.apply_single_dependency_update`, the
exact same `is_writable`/`line_updater_for`/`_safe_manifest_path`/
`_backup_manifests` primitives `scori update --apply` itself is built on —
this module never reimplements manifest-writing.

All state transitions (sort, filter, selection, marking, applying) live in
plain functions over `TuiState` below, with no `curses` call anywhere in
them, specifically so they're unit-testable without a real terminal — only
`run_tui`/`_main_loop`/`_draw*` touch `curses` itself, and are a thin,
mostly-untested rendering/input shell around those pure functions.
"""

from __future__ import annotations

import curses
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._types import FrictionResult

_FLAGGED_LABELS = ("High", "Critical")


@dataclass
class TuiState:
    results: list[FrictionResult]
    sort_key: str = "score"  # "score" | "name"
    filter_mode: str = "all"  # "all" | "flagged"
    selected_index: int = 0
    marked: set[str] = field(default_factory=set)


def visible_rows(state: TuiState) -> list[FrictionResult]:
    """The current sort+filter applied to `state.results` — recomputed on
    every call rather than cached, since there are at most a few hundred
    rows and this keeps sort/filter toggles trivially simple (no cache
    invalidation to get wrong)."""
    rows = state.results
    if state.filter_mode == "flagged":
        rows = [r for r in rows if r["label"] in _FLAGGED_LABELS]
    if state.sort_key == "name":
        return sorted(rows, key=lambda r: r["name"].lower())
    return sorted(rows, key=lambda r: r["score"], reverse=True)


def clamp_selection(state: TuiState) -> None:
    """Keep `selected_index` in range after the visible row count changes
    (a sort/filter toggle, or starting out with fewer rows than the old
    index) — called at the start of every mutation below rather than
    trusting callers to call it themselves."""
    rows = visible_rows(state)
    if not rows:
        state.selected_index = 0
        return
    state.selected_index = max(0, min(state.selected_index, len(rows) - 1))


def move_selection(state: TuiState, delta: int) -> None:
    rows = visible_rows(state)
    if not rows:
        return
    state.selected_index = max(0, min(state.selected_index + delta, len(rows) - 1))


def toggle_sort(state: TuiState) -> None:
    state.sort_key = "name" if state.sort_key == "score" else "score"
    clamp_selection(state)


def cycle_filter(state: TuiState) -> None:
    state.filter_mode = "flagged" if state.filter_mode == "all" else "all"
    clamp_selection(state)


def selected_result(state: TuiState) -> FrictionResult | None:
    rows = visible_rows(state)
    if not rows or state.selected_index >= len(rows):
        return None
    return rows[state.selected_index]


def toggle_mark(state: TuiState) -> str | None:
    """Mark/unmark the currently selected row for `apply_marked()`.
    Returns the toggled package's name, or None when nothing is selected
    (an empty filtered view)."""
    r = selected_result(state)
    if r is None:
        return None
    name = r["name"]
    if name in state.marked:
        state.marked.discard(name)
    else:
        state.marked.add(name)
    return name


def apply_marked(
    state: TuiState,
    dep_map: dict[str, str],
    apply_fn: Callable[[str, str, str], str],
) -> list[str]:
    """Apply every marked dependency's update via `apply_fn(name, latest,
    source_file) -> message`. `apply_fn` is dependency-injected so this is
    testable without a real manifest file — the real caller passes a thin
    wrapper around `__main__.apply_single_dependency_update`.

    Always clears `marked` afterward, including for entries that failed:
    each failure's message already explains why (unwritable ecosystem,
    missing manifest, ...), and leaving it marked would just re-attempt
    the identical failure on the next 'a' press.
    """
    if not state.marked:
        return []
    by_name = {r["name"]: r for r in state.results}
    messages: list[str] = []
    for name in sorted(state.marked):
        r = by_name.get(name)
        if r is None:
            continue
        source_file = dep_map.get(name.lower())
        if source_file is None:
            messages.append(f"{name}: no source file on record")
            continue
        messages.append(apply_fn(name, r["latest_version"], source_file))
    state.marked.clear()
    return messages


# ---------------------------------------------------------------------------
# curses rendering/input loop — thin, deliberately untested without a real
# terminal; all actual logic above this point is plain functions.
# ---------------------------------------------------------------------------


def _detail_lines(r: FrictionResult) -> list[str]:
    lines = [
        f"Package: {r['name']}",
        f"Current -> Latest: {r['current_version']} -> {r['latest_version']}",
        f"Score: {r['score']} ({r['label']})",
        f"Version jump: {r['version_jump']}",
        f"Months outdated: {r['months_outdated']:.1f}",
        f"Transitive dependents affected: {r['transitive_affected']}",
        f"CVEs (current/latest): {r['cve_current']}/{r['cve_latest']}",
        f"Yanked: {r['yanked']}",
    ]
    if r["cwe_ids"]:
        lines.append(f"CWE IDs: {', '.join(r['cwe_ids'])}")
    if r["breaking_signals"]:
        lines.append("Breaking signals:")
        lines.extend(f"  - {s}" for s in r["breaking_signals"])
    if r["license"]:
        flag = " (incompatible)" if r["license_incompatible"] else ""
        lines.append(f"License: {r['license']}{flag}")
    if r["install_script_risk"]:
        lines.append(
            "Install-script risk: " + "; ".join(r["install_script_signals"])
        )
    if r["typosquat_risk"]:
        lines.append(f"Possible typosquat of: {r['typosquat_similar_to']}")
    if r["scorecard_score"] is not None:
        lines.append(f"OpenSSF Scorecard: {r['scorecard_score']:.1f}/10")
    if r["active_maintainers"] is not None:
        lines.append(f"Active maintainers (last 90d): {r['active_maintainers']}")
    if r["days_since_last_commit"] is not None:
        lines.append(f"Last commit: {r['days_since_last_commit']} day(s) ago")
    lines.append(f"Recommendation: {r['recommendation']}")
    return lines


def _draw(stdscr: Any, state: TuiState, status: str) -> None:
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    rows = visible_rows(state)
    clamp_selection(state)

    header = (
        f"scori tui — {len(rows)} shown (sort={state.sort_key}, "
        f"filter={state.filter_mode}, marked={len(state.marked)})"
    )
    stdscr.addnstr(0, 0, header, max(width - 1, 0), curses.A_BOLD)
    col_header = f"  {'Package':28}{'Current':12}{'Latest':12}{'Score':7}Label"
    stdscr.addnstr(1, 0, col_header, max(width - 1, 0), curses.A_UNDERLINE)

    list_height = max(height - 4, 1)
    top = 0
    if state.selected_index >= list_height:
        top = state.selected_index - list_height + 1

    for row_i, r in enumerate(rows[top : top + list_height]):
        actual_i = top + row_i
        marker = "*" if r["name"] in state.marked else " "
        line = (
            f"{marker} {r['name'][:26]:26}  "
            f"{r['current_version'][:10]:10}  {r['latest_version'][:10]:10}  "
            f"{r['score']:4} {r['label']}"
        )
        attr = curses.A_REVERSE if actual_i == state.selected_index else curses.A_NORMAL
        stdscr.addnstr(2 + row_i, 0, line, max(width - 1, 0), attr)

    footer = (
        "j/k ↑↓ move  Enter details  space mark  "
        "s sort  f filter  a apply marked  q quit"
    )
    stdscr.addnstr(height - 2, 0, footer[: max(width - 1, 0)], max(width - 1, 0))
    if status:
        stdscr.addnstr(height - 1, 0, status[: max(width - 1, 0)], max(width - 1, 0))
    stdscr.refresh()


def _draw_details(stdscr: Any, r: FrictionResult) -> None:
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    title = f"Details — {r['name']} (press any key to go back)"
    stdscr.addnstr(0, 0, title, max(width - 1, 0), curses.A_BOLD)
    for i, line in enumerate(_detail_lines(r)[: max(height - 2, 0)]):
        stdscr.addnstr(1 + i, 0, line[: max(width - 1, 0)], max(width - 1, 0))
    stdscr.refresh()
    stdscr.getch()


def _apply_fn_for(project_root: Path) -> Callable[[str, str, str], str]:
    # Lazy, call-time import: __main__.py imports this module lazily too
    # (inside _cmd_tui, matching every other CLI-specific heavy module's
    # own import style, e.g. depgraph/cacheio), so there's no module-level
    # circular import between the two either way.
    from .__main__ import apply_single_dependency_update

    def _apply(name: str, latest: str, source_file: str) -> str:
        return apply_single_dependency_update(project_root, name, latest, source_file)

    return _apply


def _main_loop(
    stdscr: Any,
    state: TuiState,
    project_root: Path,
    dep_map: dict[str, str],
) -> None:
    curses.curs_set(0)
    stdscr.keypad(True)
    apply_fn = _apply_fn_for(project_root)
    status = ""
    while True:
        _draw(stdscr, state, status)
        status = ""
        ch = stdscr.getch()
        if ch in (ord("q"), 27):  # q or Esc
            return
        if ch in (curses.KEY_UP, ord("k")):
            move_selection(state, -1)
        elif ch in (curses.KEY_DOWN, ord("j")):
            move_selection(state, 1)
        elif ch in (curses.KEY_ENTER, 10, 13):
            r = selected_result(state)
            if r is not None:
                _draw_details(stdscr, r)
        elif ch == ord(" "):
            toggle_mark(state)
        elif ch == ord("s"):
            toggle_sort(state)
        elif ch == ord("f"):
            cycle_filter(state)
        elif ch == ord("a"):
            messages = apply_marked(state, dep_map, apply_fn)
            status = "; ".join(messages) if messages else "Nothing marked."


def run_tui(
    results: list[FrictionResult], project_root: Path, dep_map: dict[str, str]
) -> None:
    """Entry point for `scori tui`. Wrapped in `curses.wrapper()` — its
    standard way of guaranteeing the terminal is restored on exit,
    including on an unhandled exception, rather than hand-rolling
    terminal-state save/restore."""
    state = TuiState(results=list(results))
    curses.wrapper(_main_loop, state, project_root, dep_map)
