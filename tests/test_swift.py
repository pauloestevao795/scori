"""Tests for the Swift (Swift Package Manager) ecosystem adapter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.friction import _osv_cache
from scori.swift import (
    _extract_version_spec,
    _find_package_calls,
    _from_package_resolved,
    _from_package_swift,
    _github_owner_repo,
    _package_identity,
    compute_swift,
    load_transitive_counts_swift,
    scan_swift,
)

_PACKAGE_SWIFT = """// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [
        .package(url: "https://github.com/apple/swift-log.git", from: "1.5.0"),
        .package(url: "https://github.com/vapor/vapor.git", "4.0.0"..<"5.0.0"),
        .package(path: "../LocalPackage"),
    ],
    targets: []
)
"""

_PACKAGE_RESOLVED_V2 = json.dumps({
    "pins": [
        {
            "identity": "swift-log",
            "kind": "remoteSourceControl",
            "location": "https://github.com/apple/swift-log.git",
            "state": {"revision": "abc123", "version": "1.5.3"},
        }
    ],
    "version": 2,
})

_PACKAGE_RESOLVED_V1 = json.dumps({
    "object": {
        "pins": [
            {
                "package": "swift-log",
                "repositoryURL": "https://github.com/apple/swift-log.git",
                "state": {"branch": None, "revision": "abc123", "version": "1.5.3"},
            }
        ]
    },
    "version": 1,
})


# ---------------------------------------------------------------------------
# _find_package_calls / _extract_version_spec
# ---------------------------------------------------------------------------


def test_find_package_calls_count() -> None:
    calls = _find_package_calls(_PACKAGE_SWIFT)
    assert len(calls) == 3


def test_extract_version_spec_from() -> None:
    assert _extract_version_spec('(url: "x", from: "1.5.0")') == "1.5.0"


def test_extract_version_spec_exact() -> None:
    assert _extract_version_spec('(url: "x", exact: "2.0.0")') == "2.0.0"


def test_extract_version_spec_range() -> None:
    assert _extract_version_spec('(url: "x", "4.0.0"..<"5.0.0")') == "4.0.0"


def test_extract_version_spec_up_to_next_major() -> None:
    assert _extract_version_spec('(url: "x", .upToNextMajor(from: "1.0.0"))') == "1.0.0"


def test_extract_version_spec_none() -> None:
    assert _extract_version_spec('(path: "../Local")') == ""


# ---------------------------------------------------------------------------
# _package_identity / _github_owner_repo
# ---------------------------------------------------------------------------


def test_package_identity_strips_git_suffix() -> None:
    assert _package_identity("https://github.com/apple/swift-log.git") == "swift-log"


def test_package_identity_no_git_suffix() -> None:
    assert _package_identity("https://github.com/apple/swift-log") == "swift-log"


def test_github_owner_repo_match() -> None:
    assert _github_owner_repo("https://github.com/apple/swift-log.git") == (
        "apple",
        "swift-log",
    )


def test_github_owner_repo_no_match() -> None:
    assert _github_owner_repo("https://gitlab.com/foo/bar.git") is None


# ---------------------------------------------------------------------------
# _from_package_swift
# ---------------------------------------------------------------------------


def test_from_package_swift_basic(tmp_path: Path) -> None:
    (tmp_path / "Package.swift").write_text(_PACKAGE_SWIFT)
    deps = _from_package_swift(tmp_path / "Package.swift")
    urls = {d["name"] for d in deps}
    assert urls == {
        "https://github.com/apple/swift-log.git",
        "https://github.com/vapor/vapor.git",
    }


def test_from_package_swift_skips_path_dependency(tmp_path: Path) -> None:
    (tmp_path / "Package.swift").write_text(_PACKAGE_SWIFT)
    deps = _from_package_swift(tmp_path / "Package.swift")
    assert all("LocalPackage" not in d["name"] for d in deps)


def test_from_package_swift_version_spec(tmp_path: Path) -> None:
    (tmp_path / "Package.swift").write_text(_PACKAGE_SWIFT)
    deps = _from_package_swift(tmp_path / "Package.swift")
    log_dep = next(d for d in deps if "swift-log" in d["name"])
    assert log_dep["version_spec"] == "1.5.0"
    assert log_dep["source_file"] == "Package.swift"


def test_from_package_swift_no_deps(tmp_path: Path) -> None:
    (tmp_path / "Package.swift").write_text(
        'let package = Package(name: "Empty", dependencies: [])'
    )
    assert _from_package_swift(tmp_path / "Package.swift") == []


# ---------------------------------------------------------------------------
# _from_package_resolved
# ---------------------------------------------------------------------------


def test_from_package_resolved_v2(tmp_path: Path) -> None:
    (tmp_path / "Package.resolved").write_text(_PACKAGE_RESOLVED_V2)
    assert _from_package_resolved("swift-log", tmp_path) == "1.5.3"


def test_from_package_resolved_v1(tmp_path: Path) -> None:
    (tmp_path / "Package.resolved").write_text(_PACKAGE_RESOLVED_V1)
    assert _from_package_resolved("swift-log", tmp_path) == "1.5.3"


def test_from_package_resolved_missing(tmp_path: Path) -> None:
    (tmp_path / "Package.resolved").write_text(_PACKAGE_RESOLVED_V2)
    assert _from_package_resolved("nonexistent", tmp_path) == ""


def test_from_package_resolved_no_file(tmp_path: Path) -> None:
    assert _from_package_resolved("swift-log", tmp_path) == ""


# ---------------------------------------------------------------------------
# load_transitive_counts_swift
# ---------------------------------------------------------------------------


def test_load_transitive_counts_swift_always_empty(tmp_path: Path) -> None:
    assert load_transitive_counts_swift(tmp_path) == {}


# ---------------------------------------------------------------------------
# scan_swift
# ---------------------------------------------------------------------------


def test_scan_swift_basic(tmp_path: Path) -> None:
    (tmp_path / "Package.swift").write_text(_PACKAGE_SWIFT)
    deps = scan_swift(tmp_path)
    assert len(deps) == 2


def test_scan_swift_skips_build_dir(tmp_path: Path) -> None:
    build = tmp_path / ".build"
    build.mkdir()
    (build / "Package.swift").write_text(_PACKAGE_SWIFT)
    assert scan_swift(tmp_path) == []


def test_scan_swift_empty_project(tmp_path: Path) -> None:
    assert scan_swift(tmp_path) == []


# ---------------------------------------------------------------------------
# compute_swift
# ---------------------------------------------------------------------------


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_github_license")
@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_basic(
    mock_fetch: Any, mock_scorecard: Any, mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    url = "https://github.com/apple/swift-log.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.0.0", "SwiftURL")] = (0, 0, [])
    _osv_cache[(url, "1.5.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "1.5.0",
        "published_by_version": {},
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)
    assert result["name"] == "swift-log"
    assert result["current_version"] == "1.0.0"
    assert result["latest_version"] == "1.5.0"
    assert result["version_jump"] == "minor"
    assert result["breaking_signals"] == []
    assert result["yanked"] is False


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_github_license")
@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_includes_license(
    mock_fetch: Any, mock_scorecard: Any, mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    url = "https://github.com/apple/swift-log.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.0.0", "SwiftURL")] = (0, 0, [])
    _osv_cache[(url, "1.5.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "1.5.0",
        "published_by_version": {},
    }
    mock_scorecard.return_value = None
    mock_license.return_value = "Apache-2.0"
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)
    assert result["license"] == "Apache-2.0"
    mock_license.assert_called_once_with("apple", "swift-log")


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_github_license")
@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_up_to_date(
    mock_fetch: Any, mock_scorecard: Any, mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    url = "https://github.com/vapor/vapor.git"
    _osv_cache.clear()
    _osv_cache[(url, "4.0.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "4.0.0",
        "published_by_version": {},
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="4.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)
    assert result["score"] == 0


@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_unresolvable_latest(
    mock_fetch: Any, mock_scorecard: Any, tmp_path: Path
) -> None:
    """Non-GitHub-hosted packages can't be resolved -> unknown jump, no crash."""
    url = "https://gitlab.com/foo/bar.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.0.0", "SwiftURL")] = (0, 0, [])
    _osv_cache[(url, "0.0.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "0.0.0",
        "published_by_version": {},
    }
    mock_scorecard.return_value = None

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)
    assert result["version_jump"] == "unknown"
    assert result["score"] == 0


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_github_license")
@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_with_cves(
    mock_fetch: Any, mock_scorecard: Any, mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    url = "https://github.com/foo/vuln.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.0.0", "SwiftURL")] = (2, 3, ["CWE-79"])
    _osv_cache[(url, "1.1.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "1.1.0",
        "published_by_version": {},
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-79"]


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_github_license")
@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_prefers_resolved_version(
    mock_fetch: Any, mock_scorecard: Any, mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    (tmp_path / "Package.resolved").write_text(_PACKAGE_RESOLVED_V2)
    url = "https://github.com/apple/swift-log.git"
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "1.5.3",
        "published_by_version": {},
    }
    mock_scorecard.return_value = None
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None
    _osv_cache.clear()
    _osv_cache[(url, "1.5.3", "SwiftURL")] = (0, 0, [])

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.5.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)
    assert result["current_version"] == "1.5.3"


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_github_license")
@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_includes_scorecard_score(
    mock_fetch: Any, mock_scorecard: Any, mock_license: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    url = "https://github.com/apple/swift-log.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.5.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "1.5.0",
        "published_by_version": {},
    }
    mock_scorecard.return_value = 7.2
    mock_license.return_value = None
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.5.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)

    assert result["scorecard_score"] == 7.2
    mock_scorecard.assert_called_once_with("apple", "swift-log")


@patch("scori.swift._fetch_days_since_last_commit")
@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_swift")
def test_compute_swift_includes_maintainer_signals(
    mock_fetch: Any, mock_maintainers: Any, mock_last_commit: Any, tmp_path: Path
) -> None:
    url = "https://github.com/apple/swift-log.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.5.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "1.5.0",
        "published_by_version": {},
    }
    mock_maintainers.return_value = 2
    mock_last_commit.return_value = 400

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.5.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)

    assert result["active_maintainers"] == 2
    assert result["days_since_last_commit"] == 400
    mock_maintainers.assert_called_once_with("apple", "swift-log")


@patch("scori.swift._fetch_active_maintainers")
@patch("scori.swift._fetch_swift")
def test_compute_swift_maintainer_signals_none_for_non_github_url(
    mock_fetch: Any, mock_maintainers: Any, tmp_path: Path
) -> None:
    url = "https://gitlab.com/foo/bar.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.0.0", "SwiftURL")] = (0, 0, [])
    _osv_cache[(url, "0.0.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "0.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)

    assert result["active_maintainers"] is None
    assert result["days_since_last_commit"] is None
    mock_maintainers.assert_not_called()


@patch("scori.swift._fetch_scorecard_score")
@patch("scori.swift._fetch_swift")
def test_compute_swift_scorecard_none_for_non_github_url(
    mock_fetch: Any, mock_scorecard: Any, tmp_path: Path
) -> None:
    url = "https://gitlab.com/foo/bar.git"
    _osv_cache.clear()
    _osv_cache[(url, "1.0.0", "SwiftURL")] = (0, 0, [])
    _osv_cache[(url, "0.0.0", "SwiftURL")] = (0, 0, [])
    mock_fetch.return_value = {
        "url": url,
        "latest_version": "0.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(name=url, version_spec="1.0.0", source_file="Package.swift")
    result = compute_swift(dep, project_root=tmp_path)

    assert result["scorecard_score"] is None
    mock_scorecard.assert_not_called()
