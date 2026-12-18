"""Tests for `scori history`'s compact-by-default table (`_cmd_history`'s
`verbose` flag, `_fmt_history_span`, `_history_date_labels`) — added after
the v2.20.1 capability showcase found this table had the exact
unbounded-column overflow problem `friction` had before v2.20.0: one column
per snapshot, never capped, wrapping every header into an unreadable
vertical letter-stack at a normal terminal width."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from scori.__main__ import (
    _cmd_history,
    _fmt_history_score,
    _fmt_history_span,
    _history_date_labels,
)
from scori.history import save_snapshot


def _result(name: str, score: int) -> dict:  # type: ignore[type-arg]
    return {"name": name, "score": score}


def _history_ns(
    path: str, limit: int = 10, verbose: bool = False
) -> argparse.Namespace:
    return argparse.Namespace(path=path, limit=limit, verbose=verbose)


# ---------------------------------------------------------------------------
# _fmt_history_span — compact "first -> latest" summary
# ---------------------------------------------------------------------------


def test_fmt_history_span_same_score_shows_once() -> None:
    assert _fmt_history_span(45, 45) == _fmt_history_score(45)


def test_fmt_history_span_shows_arrow_when_changed() -> None:
    out = _fmt_history_span(10, 40)
    assert "→" in out
    assert "10" in out
    assert "40" in out


def test_fmt_history_span_both_none_is_dash() -> None:
    assert _fmt_history_span(None, None) == "—"


def test_fmt_history_span_partial_none_uses_question_mark() -> None:
    assert "?" in _fmt_history_span(None, 20)
    assert "?" in _fmt_history_span(20, None)


# ---------------------------------------------------------------------------
# _history_date_labels — disambiguates same-day snapshots with a time suffix
# ---------------------------------------------------------------------------


def test_history_date_labels_plain_when_dates_differ() -> None:
    labels = _history_date_labels([{"ts": 0}, {"ts": 86400}])
    assert all(re.fullmatch(r"\d{2}-\d{2}", label) for label in labels)


def test_history_date_labels_adds_time_when_same_day() -> None:
    labels = _history_date_labels([{"ts": 1000}, {"ts": 2000}])
    assert len(set(labels)) == 2
    assert all(re.fullmatch(r"\d{2}-\d{2} \d{2}:\d{2}", label) for label in labels)


# ---------------------------------------------------------------------------
# _cmd_history — compact default vs. --verbose
# ---------------------------------------------------------------------------


def test_cmd_history_default_is_compact(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    from scori import history as hist_mod

    monkeypatch.setattr(hist_mod, "_HISTORY_DIR", tmp_path / "history")
    monkeypatch.setenv("COLUMNS", "80")
    save_snapshot(tmp_path, [_result("pkg", 10)])  # type: ignore[arg-type]
    save_snapshot(tmp_path, [_result("pkg", 40)])  # type: ignore[arg-type]

    rc = _cmd_history(_history_ns(str(tmp_path)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "Score" in out
    assert "Trend" in out
    assert "Tip: pass --verbose" in out
    collapsed = "".join(ch for ch in out if ch.isalnum() or ch == "→")
    assert "10→40" in collapsed


def test_cmd_history_verbose_shows_every_snapshot(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    from scori import history as hist_mod

    monkeypatch.setattr(hist_mod, "_HISTORY_DIR", tmp_path / "history")
    monkeypatch.setenv("COLUMNS", "200")
    save_snapshot(tmp_path, [_result("pkg", 10)])  # type: ignore[arg-type]
    save_snapshot(tmp_path, [_result("pkg", 40)])  # type: ignore[arg-type]

    rc = _cmd_history(_history_ns(str(tmp_path), verbose=True))
    assert rc == 0
    out = capsys.readouterr().out
    assert "Tip: pass --verbose" not in out
    assert "10" in out
    assert "40" in out
    # Two snapshots saved back-to-back land on the same day -> disambiguated
    # with an HH:MM suffix per _history_date_labels, not a bare duplicate date.
    assert re.search(r"\d{2}-\d{2} \d{2}:\d{2}", out)
