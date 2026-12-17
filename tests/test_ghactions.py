"""Tests for the GitHub Actions ecosystem adapter (scori.ghactions)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import requests
import responses as rsps
from packaging.version import Version

from scori._types import Dependency
from scori.friction import _osv_raw_cache
from scori.ghactions import (
    _USES_RE,
    _advisory_fixed_versions,
    _fetch_ghactions,
    _ghactions_commit_date,
    _ghactions_months_outdated,
    _ghactions_vuln_counts,
    _version_affected_by,
    compute_ghactions,
    load_transitive_counts_ghactions,
    scan_ghactions,
)

_WORKFLOW_YML = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4.1.0
      - name: codeql
        uses: github/codeql-action/init@v3
      - uses: some-org/some-action@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
"""


# ---------------------------------------------------------------------------
# _USES_RE
# ---------------------------------------------------------------------------


def test_uses_re_matches_tag_pin() -> None:
    m = _USES_RE.search("      - uses: actions/checkout@v4")
    assert m is not None
    assert m.group(1) == "actions/checkout"
    assert m.group(2) == "v4"


def test_uses_re_strips_composite_action_subdirectory() -> None:
    m = _USES_RE.search("uses: github/codeql-action/init@v3")
    assert m is not None
    assert m.group(1) == "github/codeql-action"
    assert m.group(2) == "v3"


def test_uses_re_matches_sha_pin() -> None:
    sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
    m = _USES_RE.search(f"uses: some-org/some-action@{sha}")
    assert m is not None
    assert m.group(2) == sha


def test_uses_re_matches_quoted_form() -> None:
    m = _USES_RE.search('uses: "actions/checkout@v4"')
    assert m is not None
    assert m.group(1) == "actions/checkout"


# ---------------------------------------------------------------------------
# scan_ghactions
# ---------------------------------------------------------------------------


def test_scan_ghactions_discovers_all_pins(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(_WORKFLOW_YML)

    deps = scan_ghactions(tmp_path)

    names = {d["name"] for d in deps}
    assert names == {
        "actions/checkout",
        "actions/setup-node",
        "github/codeql-action",
        "some-org/some-action",
    }


def test_scan_ghactions_records_ref_and_source_file(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(_WORKFLOW_YML)

    deps = scan_ghactions(tmp_path)

    checkout = next(d for d in deps if d["name"] == "actions/checkout")
    assert checkout["version_spec"] == "v4"
    assert checkout["source_file"] == ".github/workflows/ci.yml"


def test_scan_ghactions_dedupes_case_insensitively(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "a.yml").write_text("uses: Actions/Checkout@v4\n")
    (workflows / "b.yml").write_text("uses: actions/checkout@v3\n")

    deps = scan_ghactions(tmp_path)

    assert len(deps) == 1


def test_scan_ghactions_reads_yaml_extension(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "release.yaml").write_text("uses: actions/checkout@v4\n")

    deps = scan_ghactions(tmp_path)

    assert len(deps) == 1
    assert deps[0]["source_file"] == ".github/workflows/release.yaml"


def test_scan_ghactions_no_workflows_dir(tmp_path: Path) -> None:
    assert scan_ghactions(tmp_path) == []


def test_scan_ghactions_empty_workflow(tmp_path: Path) -> None:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text("name: CI\non: push\n")
    assert scan_ghactions(tmp_path) == []


# ---------------------------------------------------------------------------
# _fetch_ghactions
# ---------------------------------------------------------------------------


@patch("scori.ghactions._fetch_github_changelog")
@patch("scori.ghactions._fetch_github_releases")
def test_fetch_ghactions_picks_highest_stable_tag(
    mock_releases: Any,
    mock_changelog: Any,
) -> None:
    from scori.ghactions import _ghactions_cache_path

    mock_releases.return_value = [
        {"tag_name": "v5.0.0-beta1", "published_at": "2024-01-01T00:00:00Z"},
        {"tag_name": "v4.2.0", "published_at": "2023-06-01T00:00:00Z"},
        {"tag_name": "v4.1.0", "published_at": "2023-01-01T00:00:00Z"},
    ]
    mock_changelog.return_value = ""
    cache_path = _ghactions_cache_path("scori-test/fetch-stable")
    cache_path.unlink(missing_ok=True)

    try:
        data = _fetch_ghactions("scori-test", "fetch-stable")
        assert data["latest_version"] == "4.2.0"
    finally:
        cache_path.unlink(missing_ok=True)


@patch("scori.ghactions._fetch_github_changelog")
@patch("scori.ghactions._fetch_github_releases")
def test_fetch_ghactions_falls_back_when_all_prerelease(
    mock_releases: Any,
    mock_changelog: Any,
) -> None:
    from scori.ghactions import _ghactions_cache_path

    mock_releases.return_value = [
        {"tag_name": "v1.0.0-rc1", "published_at": "2024-01-01T00:00:00Z"},
    ]
    mock_changelog.return_value = ""
    cache_path = _ghactions_cache_path("scori-test/fetch-allpre")
    cache_path.unlink(missing_ok=True)

    try:
        data = _fetch_ghactions("scori-test", "fetch-allpre")
        assert data["latest_version"] == "1.0.0-rc1"
    finally:
        cache_path.unlink(missing_ok=True)


@patch("scori.ghactions._fetch_github_changelog")
@patch("scori.ghactions._fetch_github_releases")
def test_fetch_ghactions_no_releases_is_unresolved(
    mock_releases: Any,
    mock_changelog: Any,
) -> None:
    from scori.ghactions import _ghactions_cache_path

    mock_releases.return_value = []
    mock_changelog.return_value = ""
    cache_path = _ghactions_cache_path("scori-test/fetch-none")
    cache_path.unlink(missing_ok=True)

    try:
        data = _fetch_ghactions("scori-test", "fetch-none")
        assert data["latest_version"] == "0.0.0"
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# _ghactions_commit_date
# ---------------------------------------------------------------------------


def test_ghactions_commit_date_resolves_ref() -> None:
    import scori.ghactions as gh_module

    gh_module._ghactions_commit_date_cache.pop(
        ("scori-test", "commit-date", "abc123"), None
    )
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://api.github.com/repos/scori-test/commit-date/commits/abc123",
            json={"commit": {"committer": {"date": "2024-05-01T00:00:00Z"}}},
            status=200,
        )
        date = _ghactions_commit_date("scori-test", "commit-date", "abc123")
    assert date == "2024-05-01T00:00:00Z"


def test_ghactions_commit_date_caches_in_memory() -> None:
    import scori.ghactions as gh_module

    gh_module._ghactions_commit_date_cache.pop(
        ("scori-test", "commit-date-cache", "def456"), None
    )
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://api.github.com/repos/scori-test/commit-date-cache/commits/def456",
            json={"commit": {"committer": {"date": "2024-05-01T00:00:00Z"}}},
            status=200,
        )
        _ghactions_commit_date("scori-test", "commit-date-cache", "def456")
        _ghactions_commit_date("scori-test", "commit-date-cache", "def456")
        assert len(rsp.calls) == 1


def test_ghactions_commit_date_handles_network_error() -> None:
    import scori.ghactions as gh_module

    gh_module._ghactions_commit_date_cache.pop(
        ("scori-test", "commit-date-fail", "bad"), None
    )
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://api.github.com/repos/scori-test/commit-date-fail/commits/bad",
            body=requests.ConnectionError("boom"),
        )
        date = _ghactions_commit_date("scori-test", "commit-date-fail", "bad")
    assert date == ""


# ---------------------------------------------------------------------------
# _ghactions_months_outdated
# ---------------------------------------------------------------------------


def test_ghactions_months_outdated_empty_string() -> None:
    assert _ghactions_months_outdated("") == 0.0


def test_ghactions_months_outdated_invalid_date() -> None:
    assert _ghactions_months_outdated("not-a-date") == 0.0


def test_ghactions_months_outdated_real_date() -> None:
    assert _ghactions_months_outdated("2020-01-01T00:00:00Z") > 12.0


# ---------------------------------------------------------------------------
# OSV client-side version applicability
# ---------------------------------------------------------------------------


def test_advisory_fixed_versions_extracts_fixed_events() -> None:
    vuln = {
        "affected": [
            {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}
        ]
    }
    assert _advisory_fixed_versions(vuln) == ["2.0.0"]


def test_advisory_fixed_versions_no_fixed_event() -> None:
    vuln = {"affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}
    assert _advisory_fixed_versions(vuln) == []


def test_version_affected_by_below_fixed_version() -> None:
    vuln = {"affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}]}
    assert _version_affected_by(Version("1.5.0"), vuln) is True


def test_version_affected_by_at_or_above_fixed_version() -> None:
    vuln = {"affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}]}
    assert _version_affected_by(Version("2.0.0"), vuln) is False


def test_version_affected_by_no_fixed_event_always_affected() -> None:
    vuln = {"affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}
    assert _version_affected_by(Version("99.0.0"), vuln) is True


@patch("scori.ghactions._fetch_osv_raw")
def test_ghactions_vuln_counts_filters_by_parseable_version(mock_raw: Any) -> None:
    mock_raw.return_value = [
        {"affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}]},
    ]
    total, weighted, _ = _ghactions_vuln_counts("org/action", Version("2.0.0"))
    assert total == 0
    assert weighted == 0

    total, weighted, _ = _ghactions_vuln_counts("org/action", Version("1.0.0"))
    assert total == 1


@patch("scori.ghactions._fetch_osv_raw")
def test_ghactions_vuln_counts_conservative_for_sha_pin(mock_raw: Any) -> None:
    """A SHA/branch ref (version=None) can't be compared against a fix
    version, so every known advisory counts as a conservative upper bound
    rather than being hidden."""
    mock_raw.return_value = [
        {"affected": [{"ranges": [{"events": [{"fixed": "2.0.0"}]}]}]},
    ]
    total, _, _ = _ghactions_vuln_counts("org/action", None)
    assert total == 1


# ---------------------------------------------------------------------------
# load_transitive_counts_ghactions
# ---------------------------------------------------------------------------


def test_load_transitive_counts_ghactions_always_empty(tmp_path: Path) -> None:
    assert load_transitive_counts_ghactions(tmp_path) == {}


# ---------------------------------------------------------------------------
# compute_ghactions
# ---------------------------------------------------------------------------


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._ghactions_months_outdated")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_tag_pin_up_to_date(
    mock_fetch: Any,
    mock_months: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    _osv_raw_cache.clear()
    _osv_raw_cache[("actions/checkout", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "4.0.0",
        "published_by_version": {"4.0.0": "2024-01-01T00:00:00Z"},
        "releases": [],
        "changelog": "",
    }
    mock_months.return_value = 0.0
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    dep = Dependency(
        name="actions/checkout",
        version_spec="v4.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["current_version"] == "4.0.0"
    assert result["latest_version"] == "4.0.0"
    assert result["version_jump"] == "patch"
    assert result["score"] == 0


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_tag_pin_outdated(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    _osv_raw_cache.clear()
    _osv_raw_cache[("actions/checkout", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "4.2.0",
        "published_by_version": {"4.2.0": "2024-01-01T00:00:00Z"},
        "releases": [],
        "changelog": "",
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    dep = Dependency(
        name="actions/checkout",
        version_spec="v3.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["current_version"] == "3.0.0"
    assert result["latest_version"] == "4.2.0"
    assert result["version_jump"] == "major"
    assert result["score"] > 0


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._ghactions_commit_date")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_sha_pin_unknown_jump_but_scored_by_age(
    mock_fetch: Any,
    mock_commit_date: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    """A SHA pin has no semver to compare -> version_jump is "unknown", but
    months_outdated is still computed via the commit's own date, so a
    stale SHA pin isn't scored as friction-free."""
    _osv_raw_cache.clear()
    _osv_raw_cache[("some-org/some-action", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "2.0.0",
        "published_by_version": {},
        "releases": [],
        "changelog": "",
    }
    mock_commit_date.return_value = "2020-01-01T00:00:00Z"
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None
    sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"

    dep = Dependency(
        name="some-org/some-action",
        version_spec=sha,
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["current_version"] == sha
    assert result["version_jump"] == "unknown"
    assert result["months_outdated"] > 12.0


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_unresolved_latest_is_unknown_label(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    """An action scori can't find any release/tag data for at all (e.g. a
    private/internal GitHub Actions runner image) must not fabricate a
    confident score."""
    _osv_raw_cache.clear()
    _osv_raw_cache[("some-org/unlisted-action", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "0.0.0",
        "published_by_version": {},
        "releases": [],
        "changelog": "",
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    dep = Dependency(
        name="some-org/unlisted-action",
        version_spec="v1.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["latest_version"] == "0.0.0"
    assert result["score"] == 0
    assert result["label"] == "Unknown"
    assert result["version_jump"] == "unknown"


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_with_cves(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    _osv_raw_cache.clear()
    _osv_raw_cache[("tj-actions/changed-files", "", "GitHub Actions")] = [
        {
            "affected": [{"ranges": [{"events": [{"fixed": "46.0.1"}]}]}],
            "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-506"]},
        }
    ]
    mock_fetch.return_value = {
        "latest_version": "46.0.1",
        "published_by_version": {"46.0.1": "2025-03-01T00:00:00Z"},
        "releases": [],
        "changelog": "",
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    dep = Dependency(
        name="tj-actions/changed-files",
        version_spec="v45.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["cve_current"] == 1
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-506"]


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_includes_scorecard_score(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    _osv_raw_cache.clear()
    _osv_raw_cache[("actions/checkout", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "4.0.0",
        "published_by_version": {"4.0.0": "2024-01-01T00:00:00Z"},
        "releases": [],
        "changelog": "",
    }
    mock_scorecard.return_value = 8.4
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    dep = Dependency(
        name="actions/checkout",
        version_spec="v4.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["scorecard_score"] == 8.4
    mock_scorecard.assert_called_once_with("actions", "checkout")


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_includes_maintainer_signals(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    _osv_raw_cache.clear()
    _osv_raw_cache[("actions/checkout", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "4.0.0",
        "published_by_version": {"4.0.0": "2024-01-01T00:00:00Z"},
        "releases": [],
        "changelog": "",
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = 12
    mock_last_commit.return_value = 1

    dep = Dependency(
        name="actions/checkout",
        version_spec="v4.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["active_maintainers"] == 12
    assert result["days_since_last_commit"] == 1
    mock_maintainers.assert_called_once_with("actions", "checkout")
    mock_last_commit.assert_called_once_with("actions", "checkout")


@patch("scori.ghactions._fetch_days_since_last_commit")
@patch("scori.ghactions._fetch_active_maintainers")
@patch("scori.ghactions._fetch_github_license")
@patch("scori.ghactions._fetch_scorecard_score")
@patch("scori.ghactions._fetch_ghactions")
def test_compute_ghactions_includes_license(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
) -> None:
    _osv_raw_cache.clear()
    _osv_raw_cache[("actions/checkout", "", "GitHub Actions")] = []
    mock_fetch.return_value = {
        "latest_version": "4.0.0",
        "published_by_version": {"4.0.0": "2024-01-01T00:00:00Z"},
        "releases": [],
        "changelog": "",
    }
    mock_scorecard.return_value = None
    mock_license.return_value = "MIT"
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    dep = Dependency(
        name="actions/checkout",
        version_spec="v4.0.0",
        source_file=".github/workflows/ci.yml",
    )
    result = compute_ghactions(dep)

    assert result["license"] == "MIT"
    mock_license.assert_called_once_with("actions", "checkout")
