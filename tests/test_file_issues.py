import argparse
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scori.__main__ import _cmd_file_issues
from scori._registry import load_ecosystem
from scori._types import FrictionResult
from scori.file_issues import (
    build_issue_body,
    file_issues,
    issue_title,
    list_open_scori_packages,
)


def setup_function() -> None:
    load_ecosystem.cache_clear()


def _result(
    name: str = "pkg",
    score: int = 80,
    label: str = "Critical",
    current: str = "1.0.0",
    latest: str = "2.0.0",
    cve_current: int = 0,
    breaking_signals: list[str] | None = None,
    months_outdated: float = 1.0,
    license_incompatible: bool | None = None,
    install_script_risk: bool | None = None,
    install_script_signals: list[str] | None = None,
    typosquat_risk: bool | None = None,
    typosquat_similar_to: str | None = None,
    scorecard_score: float | None = None,
    active_maintainers: int | None = None,
    days_since_last_commit: int | None = None,
) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version=current,
        latest_version=latest,
        score=score,
        label=label,  # type: ignore[arg-type]
        version_jump="major",
        breaking_signals=breaking_signals or [],
        transitive_affected=0,
        months_outdated=months_outdated,
        yanked=False,
        recommendation="Review before updating",
        cve_current=cve_current,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=scorecard_score,
        license=None,
        license_incompatible=license_incompatible,
        install_script_risk=install_script_risk,
        install_script_signals=install_script_signals or [],
        typosquat_risk=typosquat_risk,
        typosquat_similar_to=typosquat_similar_to,
        active_maintainers=active_maintainers,
        days_since_last_commit=days_since_last_commit,
    )


# ---------------------------------------------------------------------------
# issue_title / build_issue_body
# ---------------------------------------------------------------------------


def test_issue_title_format() -> None:
    title = issue_title(_result(name="requests", score=92, label="Critical"))
    assert title == "scori: update requests (Critical friction, score 92)"


def test_build_issue_body_includes_signals() -> None:
    r = _result(
        name="left-pad",
        cve_current=2,
        breaking_signals=["BREAKING CHANGE: removed foo()"],
        months_outdated=14.0,
        license_incompatible=True,
        install_script_risk=True,
        install_script_signals=["postinstall: node install.js"],
        typosquat_risk=True,
        typosquat_similar_to="left_pad",
        scorecard_score=3.2,
        active_maintainers=1,
        days_since_last_commit=400,
    )
    body = build_issue_body(r)
    assert "left-pad" in body
    assert "1.0.0" in body and "2.0.0" in body
    assert "2 known CVE(s)" in body
    assert "BREAKING CHANGE: removed foo()" in body
    assert "14 month(s) outdated" in body
    assert "License incompatible" in body
    assert "Risky install script" in body and "install.js" in body
    assert "Possible typosquat of `left_pad`" in body
    assert "Scorecard: 3.2/10" in body
    assert "Active maintainers (last 90d): 1" in body
    assert "Last commit: 400 day(s) ago" in body


def test_build_issue_body_no_signals() -> None:
    body = build_issue_body(_result(cve_current=0, months_outdated=0.0))
    assert "No additional signals flagged." in body


# ---------------------------------------------------------------------------
# file_issues — filtering, dry-run, jira scoping, apply/error paths
# ---------------------------------------------------------------------------


def test_file_issues_filters_by_threshold(tmp_path: Path) -> None:
    results = [_result(name="risky", score=90), _result(name="safe", score=10)]
    outcome = file_issues(tmp_path, results, threshold=75, dry_run=True)
    names = [r["name"] for r in outcome["candidates"]]
    assert names == ["risky"]
    assert outcome["dry_run"] is True
    assert outcome["created"] == []


def test_file_issues_dry_run_makes_no_network_calls(tmp_path: Path) -> None:
    with patch("scori.file_issues.requests") as mock_requests:
        outcome = file_issues(
            tmp_path, [_result(score=90)], threshold=75, dry_run=True
        )
        mock_requests.post.assert_not_called()
        mock_requests.get.assert_not_called()
    assert len(outcome["candidates"]) == 1


def test_file_issues_jira_not_implemented(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Jira support is not implemented"):
        file_issues(tmp_path, [_result(score=90)], tracker="jira", dry_run=True)


def test_file_issues_jira_errors_even_in_dry_run(tmp_path: Path) -> None:
    """Tracker validation isn't deferred to --apply — a dry run with an
    unsupported tracker should say so immediately rather than silently
    behaving as if jira would work."""
    with pytest.raises(ValueError, match="not implemented"):
        file_issues(tmp_path, [_result(score=90)], tracker="jira", dry_run=True)


def test_file_issues_apply_requires_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(ValueError, match="GITHUB_TOKEN"):
        file_issues(tmp_path, [_result(score=90)], dry_run=False)


def test_file_issues_apply_requires_github_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake")
    with (
        patch("scori.file_issues.detect_github_remote", return_value=None),
        pytest.raises(ValueError, match="GitHub remote"),
    ):
        file_issues(tmp_path, [_result(score=90)], dry_run=False)


def test_file_issues_apply_creates_and_skips_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake")
    results = [
        _result(name="new-risk", score=90, label="Critical"),
        _result(name="already-filed", score=80, label="High"),
    ]
    with (
        patch("scori.file_issues.detect_github_remote", return_value=("o", "r")),
        patch(
            "scori.file_issues.list_open_scori_packages",
            return_value={"already-filed"},
        ),
        patch(
            "scori.file_issues._create_github_issue",
            return_value="https://github.com/o/r/issues/1",
        ) as mock_create,
    ):
        outcome = file_issues(tmp_path, results, threshold=75, dry_run=False)

    assert outcome["created"] == ["https://github.com/o/r/issues/1"]
    assert outcome["skipped_duplicate"] == ["already-filed"]
    mock_create.assert_called_once()
    assert mock_create.call_args[0][3]["name"] == "new-risk"


# ---------------------------------------------------------------------------
# list_open_scori_packages — title parsing, PR exclusion, pagination
# ---------------------------------------------------------------------------


def test_list_open_scori_packages_parses_titles_and_skips_prs() -> None:
    page1 = MagicMock()
    page1.ok = True
    page1.json.return_value = [
        {"title": "scori: update requests (High friction, score 80)"},
        {"title": "unrelated issue"},
        {
            "title": "scori: update flask (Low friction, score 10)",
            "pull_request": {},
        },
    ]
    page1.links = {}

    with patch("scori.file_issues.requests.get", return_value=page1) as mock_get:
        packages = list_open_scori_packages("o", "r", "tok")

    assert packages == {"requests"}
    mock_get.assert_called_once()


def test_list_open_scori_packages_raises_on_api_error() -> None:
    bad = MagicMock()
    bad.ok = False
    bad.status_code = 403
    bad.text = "rate limited"

    with (
        patch("scori.file_issues.requests.get", return_value=bad),
        pytest.raises(RuntimeError, match="403"),
    ):
        list_open_scori_packages("o", "r", "tok")


# ---------------------------------------------------------------------------
# _cmd_file_issues — CLI wiring
# ---------------------------------------------------------------------------


def _ns(
    path: str, threshold: int = 75, apply: bool = False, tracker: str = "github"
) -> argparse.Namespace:
    return argparse.Namespace(
        path=path, threshold=threshold, apply=apply, tracker=tracker, lang="python"
    )


def _write_requirements(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("demo==1.0.0\n")


def test_cmd_file_issues_dry_run_lists_candidates(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result(score=90)):
        rc = _cmd_file_issues(_ns(str(tmp_path)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "pkg" in out
    assert "Dry run" in out


def test_cmd_file_issues_below_threshold_reports_none(
    tmp_path: Path, capsys
) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result(score=10)):
        rc = _cmd_file_issues(_ns(str(tmp_path)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "No dependencies at or above threshold" in out


def test_cmd_file_issues_apply_prints_created_and_skipped(
    tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_requirements(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake")
    with (
        patch("scori.__main__.compute", return_value=_result(score=90)),
        patch("scori.file_issues.detect_github_remote", return_value=("o", "r")),
        patch("scori.file_issues.list_open_scori_packages", return_value=set()),
        patch(
            "scori.file_issues._create_github_issue",
            return_value="https://github.com/o/r/issues/7",
        ),
    ):
        rc = _cmd_file_issues(_ns(str(tmp_path), apply=True))
    assert rc == 0
    out = capsys.readouterr().out
    assert "Issue created: https://github.com/o/r/issues/7" in out


def test_cmd_file_issues_reports_error_message(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result(score=90)):
        rc = _cmd_file_issues(_ns(str(tmp_path), apply=True))
    assert rc == 1
    out = capsys.readouterr().out
    assert "Error" in out and "GITHUB_TOKEN" in out
