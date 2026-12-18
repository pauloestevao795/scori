import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from scori.__main__ import apply_single_dependency_update
from scori._types import FrictionResult
from scori.tui import (
    TuiState,
    _main_loop,
    apply_marked,
    cycle_filter,
    move_selection,
    selected_result,
    toggle_mark,
    toggle_sort,
    visible_rows,
)


def _result(
    name: str = "pkg",
    score: int = 50,
    label: str = "Medium",
    current: str = "1.0.0",
    latest: str = "2.0.0",
) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version=current,
        latest_version=latest,
        score=score,
        label=label,  # type: ignore[arg-type]
        version_jump="major",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=1.0,
        yanked=False,
        recommendation="Review before updating",
        cve_current=0,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=None,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )


def _state(*results: FrictionResult) -> TuiState:
    return TuiState(results=list(results))


# ---------------------------------------------------------------------------
# visible_rows: sort + filter
# ---------------------------------------------------------------------------


def test_visible_rows_default_sorts_by_score_descending() -> None:
    state = _state(
        _result(name="low", score=10),
        _result(name="high", score=90),
        _result(name="mid", score=50),
    )
    rows = visible_rows(state)
    assert [r["name"] for r in rows] == ["high", "mid", "low"]


def test_visible_rows_name_sort_is_alphabetical_case_insensitive() -> None:
    state = _state(_result(name="Zeta"), _result(name="alpha"), _result(name="Beta"))
    state.sort_key = "name"
    rows = visible_rows(state)
    assert [r["name"] for r in rows] == ["alpha", "Beta", "Zeta"]


def test_visible_rows_flagged_filter_keeps_only_high_and_critical() -> None:
    state = _state(
        _result(name="a", label="Low"),
        _result(name="b", label="High"),
        _result(name="c", label="Critical"),
        _result(name="d", label="Medium"),
    )
    state.filter_mode = "flagged"
    rows = visible_rows(state)
    assert {r["name"] for r in rows} == {"b", "c"}


# ---------------------------------------------------------------------------
# selection bounds
# ---------------------------------------------------------------------------


def test_move_selection_does_not_go_below_zero() -> None:
    state = _state(_result(name="a"), _result(name="b"))
    move_selection(state, -5)
    assert state.selected_index == 0


def test_move_selection_does_not_exceed_last_row() -> None:
    state = _state(_result(name="a"), _result(name="b"), _result(name="c"))
    move_selection(state, 100)
    assert state.selected_index == 2


def test_move_selection_on_empty_rows_is_a_no_op() -> None:
    state = _state(_result(name="a", label="Low"))
    state.filter_mode = "flagged"  # filters everything out
    move_selection(state, 1)
    assert state.selected_index == 0


def test_clamp_selection_after_filter_shrinks_visible_rows() -> None:
    state = _state(
        _result(name="a", label="Critical", score=90),
        _result(name="b", label="Low", score=10),
    )
    state.selected_index = 1  # pointing at "b" (Low) while unfiltered
    cycle_filter(state)  # now filtered to flagged-only -> just "a"
    assert state.filter_mode == "flagged"
    assert state.selected_index == 0
    assert selected_result(state)["name"] == "a"


def test_cycle_filter_toggles_back_to_all() -> None:
    state = _state(_result(name="a"))
    cycle_filter(state)
    assert state.filter_mode == "flagged"
    cycle_filter(state)
    assert state.filter_mode == "all"


def test_toggle_sort_toggles_between_score_and_name() -> None:
    state = _state(_result(name="a"))
    assert state.sort_key == "score"
    toggle_sort(state)
    assert state.sort_key == "name"
    toggle_sort(state)
    assert state.sort_key == "score"


def test_selected_result_is_none_when_no_rows_visible() -> None:
    state = _state(_result(name="a", label="Low"))
    state.filter_mode = "flagged"
    assert selected_result(state) is None


# ---------------------------------------------------------------------------
# marking
# ---------------------------------------------------------------------------


def test_toggle_mark_marks_then_unmarks_the_selected_row() -> None:
    state = _state(_result(name="pkg", score=90))
    name = toggle_mark(state)
    assert name == "pkg"
    assert "pkg" in state.marked
    toggle_mark(state)
    assert "pkg" not in state.marked


def test_toggle_mark_returns_none_when_nothing_selected() -> None:
    state = _state(_result(name="a", label="Low"))
    state.filter_mode = "flagged"
    assert toggle_mark(state) is None


# ---------------------------------------------------------------------------
# apply_marked (dependency-injected apply_fn — no real file I/O)
# ---------------------------------------------------------------------------


def test_apply_marked_calls_apply_fn_for_each_marked_dependency() -> None:
    state = _state(
        _result(name="alpha", latest="2.0.0"), _result(name="beta", latest="3.0.0")
    )
    state.marked = {"alpha", "beta"}
    dep_map = {"alpha": "requirements.txt", "beta": "package.json"}
    calls = []

    def fake_apply(name: str, latest: str, source_file: str) -> str:
        calls.append((name, latest, source_file))
        return f"{name}: ok"

    messages = apply_marked(state, dep_map, fake_apply)

    assert sorted(calls) == [
        ("alpha", "2.0.0", "requirements.txt"),
        ("beta", "3.0.0", "package.json"),
    ]
    assert sorted(messages) == ["alpha: ok", "beta: ok"]
    assert state.marked == set()  # cleared after, regardless of outcome


def test_apply_marked_with_nothing_marked_returns_empty_and_calls_nothing() -> None:
    state = _state(_result(name="alpha"))

    def fail_if_called(name: str, latest: str, source_file: str) -> str:
        raise AssertionError("apply_fn should not be called with nothing marked")

    assert apply_marked(state, {}, fail_if_called) == []


def test_apply_marked_missing_source_file_reports_without_calling_apply_fn() -> None:
    state = _state(_result(name="alpha"))
    state.marked = {"alpha"}

    def fail_if_called(name: str, latest: str, source_file: str) -> str:
        raise AssertionError("apply_fn should not be called without a source file")

    messages = apply_marked(state, {}, fail_if_called)
    assert messages == ["alpha: no source file on record"]
    assert state.marked == set()


# ---------------------------------------------------------------------------
# apply_single_dependency_update — the real function `scori tui`'s `a` key
# wires into `apply_marked`'s `apply_fn`; same primitives `scori update
# --apply` is built on (is_writable/line_updater_for/_safe_manifest_path).
# ---------------------------------------------------------------------------


def test_apply_single_dependency_update_writes_a_writable_manifest(
    tmp_path: Path,
) -> None:
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    message = apply_single_dependency_update(
        tmp_path, "lodash", "4.17.21", "package.json"
    )

    assert "updated to 4.17.21" in message
    assert '"4.17.21"' in pkg.read_text(encoding="utf-8")
    assert (tmp_path / ".scori-backup" / "package.json").exists()


def test_apply_single_dependency_update_read_only_ecosystem_leaves_file_untouched(
    tmp_path: Path,
) -> None:
    pom = tmp_path / "pom.xml"
    original = (
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<dependencies>"
        "<dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
        "<version>4.13.2</version></dependency>"
        "</dependencies></project>"
    )
    pom.write_text(original, encoding="utf-8")

    message = apply_single_dependency_update(
        tmp_path, "junit:junit", "4.13.3", "pom.xml"
    )

    assert "not supported" in message
    assert pom.read_text(encoding="utf-8") == original


def test_apply_single_dependency_update_missing_manifest_reports_clearly(
    tmp_path: Path,
) -> None:
    message = apply_single_dependency_update(
        tmp_path, "lodash", "4.17.21", "package.json"
    )
    assert "not found" in message


# ---------------------------------------------------------------------------
# _main_loop — the actual curses key-dispatch, exercised against a mocked
# screen. `curses.curs_set`/`initscr` need a real terminal scori's test
# environment doesn't have, so only that one call is patched; every other
# `curses` constant (KEY_UP, A_BOLD, ord(...), ...) is a plain module-level
# value that needs no screen at all, confirmed by `curses` importing cleanly
# with no terminal present.
# ---------------------------------------------------------------------------


def test_main_loop_dispatches_keys_to_the_real_state_functions(
    tmp_path: Path,
) -> None:
    state = TuiState(results=[_result(name="pkg", score=90)])
    stdscr = MagicMock()
    stdscr.getmaxyx.return_value = (24, 80)
    stdscr.getch.side_effect = [
        ord("j"),  # move down (no-op, only one row)
        ord(" "),  # mark "pkg"
        ord("s"),  # toggle sort -> name
        ord("f"),  # toggle filter -> flagged (hides "pkg", label=Medium)
        ord("q"),  # quit
    ]

    with patch("curses.curs_set"):
        _main_loop(stdscr, state, tmp_path, {})

    assert state.marked == {"pkg"}
    assert state.sort_key == "name"
    assert state.filter_mode == "flagged"
