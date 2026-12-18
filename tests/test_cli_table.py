"""Tests for the compact-by-default friction table (`_fmt_risks`/
`_format_table`'s `verbose` flag) and the end-of-run GitHub rate-limit
hint in `scori.__main__.main` — added after dogfooding scori on itself
showed the old always-12-column table wrapping unreadably at a normal
terminal width."""

from __future__ import annotations

import argparse
from pathlib import Path
from unittest.mock import patch

from scori import friction
from scori.__main__ import _cmd_friction, _fmt_risks, _format_table, main
from scori._types import FrictionResult


def setup_function() -> None:
    friction._rate_limit_hits = 0


def _result(**overrides: object) -> FrictionResult:
    base: FrictionResult = FrictionResult(
        name="demo",
        current_version="1.0.0",
        latest_version="1.1.0",
        score=10,
        label="Low",
        version_jump="minor",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=1.0,
        yanked=False,
        recommendation="Safe to update",
        cve_current=0,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=7.5,
        license="MIT",
        license_incompatible=False,
        install_script_risk=False,
        install_script_signals=[],
        typosquat_risk=False,
        typosquat_similar_to=None,
        active_maintainers=3,
        days_since_last_commit=10,
    )
    base.update(overrides)  # type: ignore[typeddict-item]
    return base


# ---------------------------------------------------------------------------
# _fmt_risks — consolidated Risks column
# ---------------------------------------------------------------------------


def test_fmt_risks_no_flags_is_dash() -> None:
    assert _fmt_risks(_result()) == "—"


def test_fmt_risks_license_incompatible() -> None:
    out = _fmt_risks(_result(license_incompatible=True, license="GPL-3.0-only"))
    assert "license" in out
    assert "GPL-3.0-only" in out


def test_fmt_risks_install_script() -> None:
    assert "install-script" in _fmt_risks(_result(install_script_risk=True))


def test_fmt_risks_typosquat() -> None:
    out = _fmt_risks(
        _result(typosquat_risk=True, typosquat_similar_to="requests")
    )
    assert "typo" in out
    assert "requests" in out


def test_fmt_risks_combines_multiple_flags() -> None:
    out = _fmt_risks(
        _result(
            license_incompatible=True,
            license="GPL-3.0-only",
            install_script_risk=True,
        )
    )
    assert "license" in out
    assert "install-script" in out


# ---------------------------------------------------------------------------
# _format_table — compact default vs. --verbose
# ---------------------------------------------------------------------------


def test_risks_column_wraps_instead_of_truncating_at_narrow_width(
    capsys, monkeypatch
) -> None:
    """Regression for the gap found in the v2.20.0 UX report: at a narrow
    terminal, a fired Risks flag must keep its full text (wrapped across
    lines) rather than losing the actionable detail — which license,
    which package it resembles — to an ellipsis."""
    monkeypatch.setenv("COLUMNS", "80")
    _format_table(
        [
            _result(
                name="gpl-lib",
                license="GPL-3.0-only",
                license_incompatible=True,
            ),
            _result(
                name="reqeusts",
                typosquat_risk=True,
                typosquat_similar_to="requests",
            ),
        ]
    )
    out = capsys.readouterr().out
    assert "…" not in out
    # Wrapped continuation lines carry only the overflowing column's text,
    # padded with spaces/box-drawing characters for every other column —
    # stripping everything but word characters/punctuation collapses those
    # continuation lines back next to each other regardless of exact wrap
    # width, so the full flagged text survives intact.
    collapsed = "".join(ch for ch in out if ch.isalnum() or ch in "-().→")
    assert "GPL-3.0-only" in collapsed
    assert "typo→requests" in collapsed


def test_format_table_default_is_compact(capsys, monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    _format_table([_result()])
    out = capsys.readouterr().out
    table_part, _, tip = out.partition("Tip:")
    assert "Risks" in table_part
    assert "Scorecard" not in table_part
    assert "Maintainers" not in table_part
    assert tip.startswith(" pass --verbose")


def test_format_table_verbose_shows_full_breakdown(capsys, monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    _format_table([_result()], verbose=True)
    out = capsys.readouterr().out
    assert "Scorecard" in out
    assert "License" in out
    assert "Maintainers" in out
    assert "Risks" not in out
    assert "Tip: pass --verbose" not in out


def _friction_ns(path: object, verbose: bool = False) -> argparse.Namespace:
    return argparse.Namespace(
        path=path,
        paths_file=None,
        format="table",
        ci=False,
        threshold=75,
        summarise=False,
        digest=False,
        stub_diff=False,
        lang="python",
        include_prereleases=False,
        verbose=verbose,
    )


def _write_requirements(root: Path) -> None:
    (root / "requirements.txt").write_text("demo==1.0.0\n")


def test_cmd_friction_verbose_flag_reaches_table(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result()):
        rc = _cmd_friction(_friction_ns(str(tmp_path), verbose=True))
    assert rc == 0
    assert "Scorecard" in capsys.readouterr().out


def test_cmd_friction_default_omits_verbose_columns(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result()):
        rc = _cmd_friction(_friction_ns(str(tmp_path)))
    assert rc == 0
    out = capsys.readouterr().out
    table_part, _, _tip = out.partition("Tip:")
    assert "Scorecard" not in table_part
    assert "Risks" in table_part


# ---------------------------------------------------------------------------
# main() — GitHub rate-limit hint
# ---------------------------------------------------------------------------


def test_main_prints_rate_limit_hint_without_token(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    friction._rate_limit_hits = 2
    rc = main(["scan", "--path", str(tmp_path)])
    assert rc == 0
    err = capsys.readouterr().err
    assert "GITHUB_TOKEN" in err
    assert "2 call(s)" in err


def test_main_suppresses_rate_limit_hint_with_token(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "dummy")
    friction._rate_limit_hits = 2
    rc = main(["scan", "--path", str(tmp_path)])
    assert rc == 0
    assert capsys.readouterr().err == ""


def test_main_no_hint_when_no_rate_limit_hits(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    rc = main(["scan", "--path", str(tmp_path)])
    assert rc == 0
    assert capsys.readouterr().err == ""
