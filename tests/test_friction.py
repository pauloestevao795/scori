import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import responses as rsps

from scori._types import Dependency
from scori.friction import (
    _CWE_TO_OWASP,
    _current_version_from_spec,
    _cvss_weight,
    _docker_label_version,
    _fetch_active_maintainers,
    _fetch_days_since_last_commit,
    _fetch_github_license,
    _fetch_osv,
    _fetch_osv_count,
    _fetch_scorecard_score,
    _github_license_cache_path,
    _label,
    _lastcommit_cache_path,
    _maintainers_cache_path,
    _osv_cache,
    _osv_raw_cache,
    _pypi_install_script_risk,
    _pypi_license,
    _scan_breaking,
    _scorecard_cache_path,
    _venv_version,
    _version_jump,
    _vuln_cwe_ids,
    compute,
)


def test_version_jump_major() -> None:
    assert _version_jump("3.0.0", "5.0.0") == ("major", 50)


def test_version_jump_minor() -> None:
    assert _version_jump("3.2.0", "3.5.0") == ("minor", 25)


def test_version_jump_patch() -> None:
    assert _version_jump("3.2.0", "3.2.5") == ("patch", 5)


def test_version_jump_equal() -> None:
    assert _version_jump("3.2.0", "3.2.0") == ("patch", 0)


def test_version_jump_invalid() -> None:
    assert _version_jump("abc", "1.0.0") == ("unknown", 0)


def test_label_buckets() -> None:
    assert _label(10)[0] == "Low"
    assert _label(40)[0] == "Medium"
    assert _label(60)[0] == "High"
    assert _label(90)[0] == "Critical"


def test_label_unresolved_latest_is_unknown_regardless_of_score() -> None:
    """When the latest version couldn't be resolved from the registry, the
    label must say so explicitly rather than mapping whatever partial
    score to a normal bucket — a score of 90 with latest_resolved=False
    does NOT mean "Critical", it means "no real assessment was possible"."""
    label, recommendation = _label(90, latest_resolved=False)
    assert label == "Unknown"
    assert "registry" in recommendation.lower()
    assert _label(0, latest_resolved=False)[0] == "Unknown"


@patch("scori.friction._gather")
def test_compute_registry_unavailable_label_is_unknown(
    mock_gather: Any, tmp_path: Path
) -> None:
    mock_gather.return_value = {
        "pypi": {},
        "releases": [],
        "changelog": "",
        "_unavailable": True,
    }
    dep = Dependency(
        name="some-private-pkg", version_spec="==1.2.3", source_file="requirements.txt"
    )
    result = compute(dep, project_root=tmp_path)
    assert result["label"] == "Unknown"
    assert result["score"] == 0
    assert result["version_jump"] == "unknown"


@patch("scori.friction._gather")
def test_compute_unresolved_latest_does_not_fabricate_major_jump(
    mock_gather: Any, tmp_path: Path
) -> None:
    """Regression: a package whose registry lookup succeeds but returns no
    usable version (latest falls back to the "0.0.0" sentinel) must not be
    scored as if a real major-version jump was found just because a real
    current_version compares "greater" than "0.0.0"."""
    _osv_cache.clear()
    _osv_cache[("some-pkg", "1.2.3", "PyPI")] = (0, 0, [])
    _osv_cache[("some-pkg", "0.0.0", "PyPI")] = (0, 0, [])
    mock_gather.return_value = {
        "pypi": {"info": {"version": ""}},
        "releases": [],
        "changelog": "",
    }
    dep = Dependency(
        name="some-pkg", version_spec="==1.2.3", source_file="requirements.txt"
    )
    result = compute(dep, project_root=tmp_path)
    assert result["current_version"] == "1.2.3"
    assert result["latest_version"] == "0.0.0"
    assert result["version_jump"] == "unknown"
    assert result["score"] == 0
    assert result["label"] == "Unknown"


@patch("scori.friction._fetch_days_since_last_commit")
@patch("scori.friction._fetch_active_maintainers")
@patch("scori.friction._fetch_scorecard_score")
@patch("scori.friction._gather")
def test_compute_includes_scorecard_score(
    mock_gather: Any,
    mock_scorecard: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    _osv_cache.clear()
    _osv_cache[("requests", "2.28.0", "PyPI")] = (0, 0, [])
    _osv_cache[("requests", "2.31.0", "PyPI")] = (0, 0, [])
    mock_gather.return_value = {
        "pypi": {"info": {"version": "2.31.0"}},
        "releases": [],
        "changelog": "",
        "owner_repo": ("psf", "requests"),
    }
    mock_scorecard.return_value = 7.5
    mock_maintainers.return_value = 5
    mock_last_commit.return_value = 3
    dep = Dependency(
        name="requests", version_spec="==2.28.0", source_file="requirements.txt"
    )
    result = compute(dep, project_root=tmp_path)
    assert result["scorecard_score"] == 7.5
    mock_scorecard.assert_called_once_with("psf", "requests")
    assert result["active_maintainers"] == 5
    assert result["days_since_last_commit"] == 3
    mock_maintainers.assert_called_once_with("psf", "requests")
    mock_last_commit.assert_called_once_with("psf", "requests")


@patch("scori.friction._fetch_days_since_last_commit")
@patch("scori.friction._fetch_active_maintainers")
@patch("scori.friction._fetch_scorecard_score")
@patch("scori.friction._gather")
def test_compute_scorecard_none_without_owner_repo(
    mock_gather: Any,
    mock_scorecard: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    _osv_cache.clear()
    _osv_cache[("some-pkg", "1.0.0", "PyPI")] = (0, 0, [])
    _osv_cache[("some-pkg", "1.0.0", "PyPI")] = (0, 0, [])
    mock_gather.return_value = {
        "pypi": {"info": {"version": "1.0.0"}},
        "releases": [],
        "changelog": "",
    }
    dep = Dependency(
        name="some-pkg", version_spec="==1.0.0", source_file="requirements.txt"
    )
    result = compute(dep, project_root=tmp_path)
    assert result["scorecard_score"] is None
    mock_scorecard.assert_not_called()
    assert result["active_maintainers"] is None
    assert result["days_since_last_commit"] is None
    mock_maintainers.assert_not_called()
    mock_last_commit.assert_not_called()


@patch("scori.friction._fetch_github_license")
@patch("scori.friction._gather")
def test_compute_includes_license(
    mock_gather: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("requests", "2.28.0", "PyPI")] = (0, 0, [])
    _osv_cache[("requests", "2.31.0", "PyPI")] = (0, 0, [])
    mock_gather.return_value = {
        "pypi": {
            "info": {
                "version": "2.31.0",
                "classifiers": ["License :: OSI Approved :: Apache Software License"],
            }
        },
        "releases": [],
        "changelog": "",
    }
    dep = Dependency(
        name="requests", version_spec="==2.28.0", source_file="requirements.txt"
    )
    result = compute(dep, project_root=tmp_path)
    assert result["license"] == "Apache Software License"
    assert result["license_incompatible"] is None


def test_pypi_license_prefers_classifier_over_license_field() -> None:
    pypi = {
        "info": {
            "license": "some messy free text blob",
            "classifiers": ["License :: OSI Approved :: MIT License"],
        }
    }
    assert _pypi_license(pypi) == "MIT License"


def test_pypi_license_falls_back_to_license_field() -> None:
    pypi = {"info": {"license": "MIT", "classifiers": []}}
    assert _pypi_license(pypi) == "MIT"


def test_pypi_license_skips_generic_osi_approved_classifier() -> None:
    pypi = {"info": {"license": "", "classifiers": ["License :: OSI Approved"]}}
    assert _pypi_license(pypi) is None


def test_pypi_license_none_when_nothing_available() -> None:
    assert _pypi_license({"info": {}}) is None


def test_pypi_install_script_risk_flags_sdist_only_release() -> None:
    pypi = {
        "releases": {
            "2.31.0": [{"packagetype": "sdist", "filename": "requests-2.31.0.tar.gz"}],
        }
    }
    risk, signals = _pypi_install_script_risk(pypi, "2.31.0")
    assert risk is True
    assert "sdist" in signals[0]


def test_pypi_install_script_risk_not_flagged_with_wheel() -> None:
    pypi = {
        "releases": {
            "2.31.0": [
                {"packagetype": "sdist", "filename": "requests-2.31.0.tar.gz"},
                {
                    "packagetype": "bdist_wheel",
                    "filename": "requests-2.31.0-py3-none-any.whl",
                },
            ],
        }
    }
    risk, signals = _pypi_install_script_risk(pypi, "2.31.0")
    assert risk is False
    assert signals == []


def test_pypi_install_script_risk_unresolved_current_is_none() -> None:
    assert _pypi_install_script_risk({"releases": {}}, "0.0.0") == (None, [])


def test_pypi_install_script_risk_no_release_metadata_is_none() -> None:
    assert _pypi_install_script_risk({"releases": {}}, "1.2.3") == (None, [])


def test_fetch_github_license_parses_spdx_id() -> None:
    cache_path = _github_license_cache_path("scori-test/sentinel-license")
    cache_path.unlink(missing_ok=True)
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://api.github.com/repos/scori-test/sentinel-license/license",
            json={"license": {"spdx_id": "MIT"}},
            status=200,
        )
        assert _fetch_github_license("scori-test", "sentinel-license") == "MIT"
    cache_path.unlink(missing_ok=True)


def test_fetch_github_license_404_caches_none() -> None:
    cache_path = _github_license_cache_path("scori-test/sentinel-no-license")
    cache_path.unlink(missing_ok=True)
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://api.github.com/repos/scori-test/sentinel-no-license/license",
            status=404,
        )
        assert _fetch_github_license("scori-test", "sentinel-no-license") is None
    assert cache_path.exists()
    cache_path.unlink(missing_ok=True)


def test_fetch_github_license_noassertion_is_none() -> None:
    cache_path = _github_license_cache_path("scori-test/sentinel-noassertion")
    cache_path.unlink(missing_ok=True)
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://api.github.com/repos/scori-test/sentinel-noassertion/license",
            json={"license": {"spdx_id": "NOASSERTION"}},
            status=200,
        )
        assert _fetch_github_license("scori-test", "sentinel-noassertion") is None
    cache_path.unlink(missing_ok=True)


def test_current_version_from_spec() -> None:
    assert _current_version_from_spec(">=2.31") == "2.31"
    assert _current_version_from_spec("==3.2.0") == "3.2.0"
    assert _current_version_from_spec("") == "0.0.0"


def test_venv_version_found(tmp_path: Path) -> None:
    sp = tmp_path / ".venv" / "lib" / "python3.11" / "site-packages"
    (sp / "uvicorn-0.46.0.dist-info").mkdir(parents=True)
    assert _venv_version(tmp_path, "uvicorn") == "0.46.0"


def test_venv_version_normalized_name(tmp_path: Path) -> None:
    sp = tmp_path / ".venv" / "lib" / "python3.11" / "site-packages"
    (sp / "python_jose-3.3.0.dist-info").mkdir(parents=True)
    assert _venv_version(tmp_path, "python-jose") == "3.3.0"


def test_venv_version_not_found(tmp_path: Path) -> None:
    assert _venv_version(tmp_path, "uvicorn") is None


def test_current_version_from_spec_resolves_venv(tmp_path: Path) -> None:
    sp = tmp_path / ".venv" / "lib" / "python3.11" / "site-packages"
    (sp / "uvicorn-0.46.0.dist-info").mkdir(parents=True)
    assert _current_version_from_spec("", "uvicorn", tmp_path) == "0.46.0"


def test_current_version_from_spec_fallback_no_venv(tmp_path: Path) -> None:
    assert _current_version_from_spec("", "uvicorn", tmp_path) == "0.0.0"


def test_docker_label_version_off_by_default() -> None:
    """No docker_image configured — must never shell out at all."""
    with patch("scori.friction.subprocess.run") as mock_run:
        assert _docker_label_version("requests", None) is None
        mock_run.assert_not_called()


def test_docker_label_version_found() -> None:
    fake = type(
        "R",
        (),
        {"returncode": 0, "stdout": '{"org.scori.pip.requests": "2.31.0"}'},
    )()
    with patch("scori.friction.subprocess.run", return_value=fake):
        assert _docker_label_version("requests", "myimage:latest") == "2.31.0"


def test_docker_label_version_normalizes_name() -> None:
    fake = type(
        "R",
        (),
        {"returncode": 0, "stdout": '{"org.scori.pip.python-jose": "3.3.0"}'},
    )()
    with patch("scori.friction.subprocess.run", return_value=fake):
        assert _docker_label_version("python_jose", "myimage:latest") == "3.3.0"


def test_docker_label_version_no_matching_label() -> None:
    fake = type(
        "R",
        (),
        {"returncode": 0, "stdout": '{"org.scori.pip.other": "1.0.0"}'},
    )()
    with patch("scori.friction.subprocess.run", return_value=fake):
        assert _docker_label_version("requests", "myimage:latest") is None


def test_docker_label_version_inspect_fails() -> None:
    fake = type("R", (), {"returncode": 1, "stdout": ""})()
    with patch("scori.friction.subprocess.run", return_value=fake):
        assert _docker_label_version("requests", "myimage:latest") is None


def test_docker_label_version_docker_not_installed() -> None:
    with patch("scori.friction.subprocess.run", side_effect=FileNotFoundError):
        assert _docker_label_version("requests", "myimage:latest") is None


def test_current_version_from_spec_resolves_docker_label(tmp_path: Path) -> None:
    with (
        patch("scori.friction._conda_version", return_value=None),
        patch("scori.friction._pyenv_version", return_value=None),
        patch("scori.friction._docker_label_version", return_value="0.46.0"),
    ):
        assert (
            _current_version_from_spec("", "uvicorn", tmp_path, "myimage:latest")
            == "0.46.0"
        )


@rsps.activate
def test_fetch_osv_count_with_vulns() -> None:
    _osv_cache.clear()
    _osv_raw_cache.clear()
    rsps.add(
        rsps.POST,
        "https://api.osv.dev/v1/query",
        json={"vulns": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]},
        status=200,
    )
    assert _fetch_osv_count("python-jose", "3.3.0") == 2


@rsps.activate
def test_fetch_osv_count_no_vulns() -> None:
    _osv_cache.clear()
    _osv_raw_cache.clear()
    rsps.add(
        rsps.POST,
        "https://api.osv.dev/v1/query",
        json={},
        status=200,
    )
    assert _fetch_osv_count("requests", "2.32.0") == 0


@rsps.activate
def test_fetch_osv_count_api_error() -> None:
    _osv_cache.clear()
    _osv_raw_cache.clear()
    rsps.add(rsps.POST, "https://api.osv.dev/v1/query", status=500)
    assert _fetch_osv_count("requests", "2.32.0") == 0


def test_fetch_osv_count_uses_cache() -> None:
    _osv_cache.clear()
    _osv_raw_cache.clear()
    _osv_cache[("requests", "2.32.0", "PyPI")] = (3, 3, [])
    assert _fetch_osv_count("requests", "2.32.0") == 3


# ---------------------------------------------------------------------------
# OpenSSF Scorecard
# ---------------------------------------------------------------------------


@rsps.activate
def test_fetch_scorecard_score_parses_real_score() -> None:
    cache_path = _scorecard_cache_path("scori-test/sentinel-repo")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.securityscorecards.dev/projects/github.com/"
        "scori-test/sentinel-repo",
        json={"score": 7.3},
        status=200,
    )
    try:
        assert _fetch_scorecard_score("scori-test", "sentinel-repo") == 7.3
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_scorecard_score_404_not_found_caches_none() -> None:
    """A project Scorecard's own crawler hasn't scanned is a genuine,
    stable "no data" — unlike a transient failure, it's safe to cache."""
    cache_path = _scorecard_cache_path("scori-test/sentinel-404")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.securityscorecards.dev/projects/github.com/"
        "scori-test/sentinel-404",
        status=404,
    )
    try:
        assert _fetch_scorecard_score("scori-test", "sentinel-404") is None
        assert cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_scorecard_score_network_error_not_cached() -> None:
    cache_path = _scorecard_cache_path("scori-test/sentinel-error")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.securityscorecards.dev/projects/github.com/"
        "scori-test/sentinel-error",
        status=500,
    )
    try:
        assert _fetch_scorecard_score("scori-test", "sentinel-error") is None
        assert not cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


def test_fetch_scorecard_score_uses_disk_cache() -> None:
    cache_path = _scorecard_cache_path("scori-test/sentinel-cached")
    cache_path.unlink(missing_ok=True)
    cache_path.write_text('{"score": 4.2}', encoding="utf-8")
    try:
        assert _fetch_scorecard_score("scori-test", "sentinel-cached") == 4.2
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Maintainer "bus factor" signal
# ---------------------------------------------------------------------------


def _weeks_ago(n: int) -> int:
    return int(time.time()) - n * 7 * 86400


@rsps.activate
def test_fetch_active_maintainers_counts_recent_contributors() -> None:
    cache_path = _maintainers_cache_path("scori-test/bus-factor")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/bus-factor/stats/contributors",
        json=[
            {
                "author": {"login": "alice"},
                "weeks": [{"w": _weeks_ago(1), "c": 3}, {"w": _weeks_ago(10), "c": 0}],
            },
            {
                "author": {"login": "bob"},
                "weeks": [{"w": _weeks_ago(2), "c": 1}],
            },
            {
                # No commits within the 90-day window -> not "active".
                "author": {"login": "carol"},
                "weeks": [{"w": _weeks_ago(30), "c": 5}],
            },
        ],
        status=200,
    )
    try:
        assert _fetch_active_maintainers("scori-test", "bus-factor") == 2
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_active_maintainers_202_not_cached() -> None:
    """GitHub computes contributor stats asynchronously and returns 202
    with an empty body on a repo's first-ever request -- treated as "not
    yet available," not an error, and deliberately not cached so a later
    run can get a real answer once GitHub finishes computing it."""
    cache_path = _maintainers_cache_path("scori-test/pending-stats")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/pending-stats/stats/contributors",
        status=202,
    )
    try:
        assert _fetch_active_maintainers("scori-test", "pending-stats") is None
        assert not cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_active_maintainers_404_caches_none() -> None:
    cache_path = _maintainers_cache_path("scori-test/missing-repo")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/missing-repo/stats/contributors",
        status=404,
    )
    try:
        assert _fetch_active_maintainers("scori-test", "missing-repo") is None
        assert cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


def test_fetch_active_maintainers_uses_disk_cache() -> None:
    cache_path = _maintainers_cache_path("scori-test/cached-maintainers")
    cache_path.unlink(missing_ok=True)
    cache_path.write_text('{"active_maintainers": 9}', encoding="utf-8")
    try:
        assert _fetch_active_maintainers("scori-test", "cached-maintainers") == 9
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_days_since_last_commit_parses_commit_date() -> None:
    cache_path = _lastcommit_cache_path("scori-test/recent-commit")
    cache_path.unlink(missing_ok=True)
    five_days_ago = datetime.now(UTC) - timedelta(days=5)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/recent-commit/commits",
        json=[
            {
                "commit": {
                    "committer": {
                        "date": five_days_ago.strftime("%Y-%m-%dT%H:%M:%SZ")
                    }
                }
            }
        ],
        status=200,
    )
    try:
        assert _fetch_days_since_last_commit("scori-test", "recent-commit") == 5
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_days_since_last_commit_404_caches_none() -> None:
    cache_path = _lastcommit_cache_path("scori-test/missing-repo-2")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/missing-repo-2/commits",
        status=404,
    )
    try:
        assert _fetch_days_since_last_commit("scori-test", "missing-repo-2") is None
        assert cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_days_since_last_commit_network_error_not_cached() -> None:
    cache_path = _lastcommit_cache_path("scori-test/commit-error")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/commit-error/commits",
        status=500,
    )
    try:
        assert _fetch_days_since_last_commit("scori-test", "commit-error") is None
        assert not cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_osv_critical_cvss_weight() -> None:
    _osv_cache.clear()
    _osv_raw_cache.clear()
    rsps.add(
        rsps.POST,
        "https://api.osv.dev/v1/query",
        json={
            "vulns": [
                {
                    "id": "GHSA-1",
                    "database_specific": {
                        "severity": "CRITICAL",
                        "cwe_ids": ["CWE-79"],
                    },
                },
                {
                    "id": "GHSA-2",
                    "database_specific": {
                        "severity": "HIGH",
                        "cwe_ids": ["CWE-89"],
                    },
                },
            ]
        },
        status=200,
    )
    total, weighted, cwe_ids = _fetch_osv("python-jose", "3.3.0")
    assert total == 2
    assert weighted == 3  # 2 (CRITICAL) + 1 (HIGH)
    assert "CWE-79" in cwe_ids
    assert "CWE-89" in cwe_ids


def test_vuln_cwe_ids_deduplication() -> None:
    vulns = [
        {"database_specific": {"cwe_ids": ["CWE-79", "CWE-89"]}},
        {"database_specific": {"cwe_ids": ["CWE-79"]}},  # duplicate
    ]
    ids = _vuln_cwe_ids(vulns)
    assert ids.count("CWE-79") == 1
    assert "CWE-89" in ids


def test_cwe_to_owasp_mapping() -> None:
    assert _CWE_TO_OWASP["CWE-79"] == "A03"  # XSS → Injection
    assert _CWE_TO_OWASP["CWE-89"] == "A03"  # SQL Injection
    assert _CWE_TO_OWASP["CWE-918"] == "A10"  # SSRF


def test_cvss_weight_critical() -> None:
    assert _cvss_weight({"database_specific": {"severity": "CRITICAL"}}) == 2


def test_cvss_weight_high() -> None:
    assert _cvss_weight({"database_specific": {"severity": "HIGH"}}) == 1


def test_cvss_weight_no_severity() -> None:
    assert _cvss_weight({}) == 1


def test_scan_breaking_detects_changelog_keywords() -> None:
    changelog = """\
## [2.0.0]
This release has a breaking change to the API.
Removed the old endpoint.

## [1.0.0]
Initial release.
"""
    signals = _scan_breaking([], "1.0.0", "2.0.0", changelog)
    assert any("CHANGELOG" in s or "changelog" in s.lower() for s in signals)


def test_scan_breaking_ignores_out_of_range_changelog() -> None:
    changelog = """\
## [2.0.0]
Nothing special here.

## [1.5.0]
breaking change here

## [1.0.0]
Initial release.
"""
    # current=1.5.0, latest=2.0.0 — the breaking in 1.5.0 is NOT in range
    signals = _scan_breaking([], "1.5.0", "2.0.0", changelog)
    assert all("1.5.0" not in s for s in signals)


def test_dependency_typeddict() -> None:
    d: Dependency = {
        "name": "x",
        "version_spec": ">=1.0",
        "source_file": "pyproject.toml",
    }
    assert d["name"] == "x"


