import argparse
from pathlib import Path
from unittest.mock import patch

from scori.__main__ import _cmd_friction, _digest_line, _print_digest
from scori._registry import load_ecosystem
from scori._types import FrictionResult


def setup_function() -> None:
    load_ecosystem.cache_clear()


def _result(
    name: str = "pkg",
    score: int = 20,
    label: str = "Low",
    current: str = "1.0.0",
    latest: str = "1.1.0",
    cve_current: int = 0,
    breaking_signals: list[str] | None = None,
    months_outdated: float = 1.0,
    license_incompatible: bool | None = None,
    install_script_risk: bool | None = None,
    typosquat_risk: bool | None = None,
    typosquat_similar_to: str | None = None,
    active_maintainers: int | None = None,
) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version=current,
        latest_version=latest,
        score=score,
        label=label,  # type: ignore[arg-type]
        version_jump="minor",
        breaking_signals=breaking_signals or [],
        transitive_affected=0,
        months_outdated=months_outdated,
        yanked=False,
        recommendation="Safe to update",
        cve_current=cve_current,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=None,
        license_incompatible=license_incompatible,
        install_script_risk=install_script_risk,
        install_script_signals=[],
        typosquat_risk=typosquat_risk,
        typosquat_similar_to=typosquat_similar_to,
        active_maintainers=active_maintainers,
        days_since_last_commit=None,
    )


# ---------------------------------------------------------------------------
# _digest_line — one compact per-dependency line, only firing signals shown
# ---------------------------------------------------------------------------


def test_digest_line_clean_dependency_has_no_signal_noise() -> None:
    line = _digest_line(_result("pkg", score=10, label="Low", months_outdated=0.2))
    assert line == "pkg: 1.0.0 → 1.1.0 | score=10 Low"


def test_digest_line_includes_only_firing_signals() -> None:
    r = _result(
        "pkg",
        score=90,
        label="Critical",
        cve_current=2,
        breaking_signals=["BREAKING CHANGE: removed foo()"],
        months_outdated=14.0,
        license_incompatible=True,
        install_script_risk=True,
        typosquat_risk=True,
        typosquat_similar_to="requests",
        active_maintainers=1,
    )
    line = _digest_line(r)
    assert "2 CVE(s)" in line
    assert "1 breaking signal(s)" in line
    assert "14mo outdated" in line
    assert "license-incompatible" in line
    assert "risky install script" in line
    assert "possible typosquat of requests" in line
    assert "1 active maintainer(s)" in line


def test_digest_line_omits_months_outdated_under_one_month() -> None:
    line = _digest_line(_result("pkg", months_outdated=0.2))
    assert "mo outdated" not in line


def test_digest_line_omits_maintainer_note_when_healthy() -> None:
    line = _digest_line(_result("pkg", active_maintainers=5))
    assert "active maintainer" not in line


# ---------------------------------------------------------------------------
# _print_digest — no pending updates / no backend / happy path
# ---------------------------------------------------------------------------


def test_print_digest_no_pending_updates(capsys) -> None:
    up_to_date = _result("pkg", current="1.0.0", latest="1.0.0")
    _print_digest([up_to_date])
    out = capsys.readouterr().out
    assert "No pending updates" in out


def test_print_digest_unresolved_latest_is_not_pending(capsys) -> None:
    unresolved = _result("pkg", current="0.0.0", latest="0.0.0")
    _print_digest([unresolved])
    out = capsys.readouterr().out
    assert "No pending updates" in out


def test_print_digest_no_backend_prints_clear_message(capsys) -> None:
    pending = _result("pkg", current="1.0.0", latest="2.0.0", score=80)
    with patch("scori.__main__.summarise_digest", return_value=""):
        _print_digest([pending])
    out = capsys.readouterr().out
    assert "No LLM backend available for --digest" in out


def test_print_digest_happy_path_prints_panel(capsys) -> None:
    pending = _result("pkg", current="1.0.0", latest="2.0.0", score=80)
    with patch(
        "scori.__main__.summarise_digest", return_value="Update pkg first."
    ) as mock_digest:
        _print_digest([pending])
    out = capsys.readouterr().out
    assert "scori — update digest" in out
    assert "Update pkg first." in out
    mock_digest.assert_called_once()
    assert mock_digest.call_args.kwargs.get("omitted_count") == 0


def test_print_digest_caps_detailed_lines_and_counts_the_rest() -> None:
    results = [
        _result(f"pkg{i}", current="1.0.0", latest="2.0.0", score=100 - i)
        for i in range(30)
    ]
    with patch("scori.__main__.summarise_digest", return_value="brief") as mock_digest:
        _print_digest(results)
    lines = mock_digest.call_args.args[0]
    assert len(lines) == 25
    assert mock_digest.call_args.kwargs.get("omitted_count") == 5
    # highest-score dependency (pkg0) must be among the detailed lines,
    # not bumped out by the cap
    assert any(line.startswith("pkg0:") for line in lines)


# ---------------------------------------------------------------------------
# CLI wiring — --digest is independent of --summarise and off by default
# ---------------------------------------------------------------------------


def _friction_ns(
    path: str, digest: bool = False, summarise: bool = False
) -> argparse.Namespace:
    return argparse.Namespace(
        path=[path],
        paths_file=None,
        format="table",
        ci=False,
        threshold=75,
        summarise=summarise,
        digest=digest,
        stub_diff=False,
        lang="python",
        include_prereleases=False,
    )


def test_cmd_friction_digest_flag_off_by_default(tmp_path: Path, capsys) -> None:
    (tmp_path / "requirements.txt").write_text("pkg==1.0.0\n")
    pending = _result("pkg", current="1.0.0", latest="2.0.0", score=80)
    with patch("scori.__main__.compute", return_value=pending):
        rc = _cmd_friction(_friction_ns(str(tmp_path)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "update digest" not in out


def test_cmd_friction_digest_flag_prints_digest(tmp_path: Path, capsys) -> None:
    (tmp_path / "requirements.txt").write_text("pkg==1.0.0\n")
    pending = _result("pkg", current="1.0.0", latest="2.0.0", score=80)
    with (
        patch("scori.__main__.compute", return_value=pending),
        patch("scori.__main__.summarise_digest", return_value="Prioritize pkg."),
    ):
        rc = _cmd_friction(_friction_ns(str(tmp_path), digest=True))
    assert rc == 0
    out = capsys.readouterr().out
    assert "Prioritize pkg." in out


def test_cmd_friction_summarise_alone_unaffected_by_digest_addition(
    tmp_path: Path, capsys
) -> None:
    (tmp_path / "requirements.txt").write_text("pkg==1.0.0\n")
    flagged = _result(
        "pkg", current="1.0.0", latest="2.0.0", score=90, label="Critical"
    )
    with (
        patch("scori.__main__.compute", return_value=flagged),
        patch("scori.__main__._summarise_result", return_value="pkg summary"),
    ):
        rc = _cmd_friction(_friction_ns(str(tmp_path), summarise=True))
    assert rc == 0
    out = capsys.readouterr().out
    assert "LLM update summaries" in out
    assert "pkg summary" in out
    assert "update digest" not in out
