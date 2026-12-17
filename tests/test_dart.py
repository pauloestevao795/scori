"""Tests for the Dart / Flutter (pub.dev) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.dart import (
    _dep_version_spec,
    _from_pubspec_lock,
    _from_pubspec_yaml,
    compute_dart,
    load_transitive_counts_dart,
    scan_dart,
)
from scori.friction import _osv_cache

_PUBSPEC_YAML = """name: my_app
version: 1.0.0+1
environment:
  sdk: '>=2.17.0 <4.0.0'

dependencies:
  flutter:
    sdk: flutter
  http: ^1.1.0
  provider: ^6.0.5
  local_pkg:
    path: ../local_pkg

dev_dependencies:
  flutter_test:
    sdk: flutter
  lints: ^2.0.0
"""

_PUBSPEC_LOCK = """packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "1.1.0"
  async:
    dependency: transitive
    description:
      name: async
      url: "https://pub.dev"
    source: hosted
    version: "2.11.0"
"""


# ---------------------------------------------------------------------------
# _dep_version_spec
# ---------------------------------------------------------------------------


def test_dep_version_spec_string() -> None:
    assert _dep_version_spec("^1.1.0") == "^1.1.0"


def test_dep_version_spec_sdk_skipped() -> None:
    assert _dep_version_spec({"sdk": "flutter"}) is None


def test_dep_version_spec_path_skipped() -> None:
    assert _dep_version_spec({"path": "../local_pkg"}) is None


def test_dep_version_spec_git_skipped() -> None:
    assert _dep_version_spec({"git": "https://github.com/foo/bar"}) is None


def test_dep_version_spec_hosted_dict_with_version() -> None:
    spec = {"hosted": "https://pub.dev", "version": "^1.0.0"}
    assert _dep_version_spec(spec) == "^1.0.0"


# ---------------------------------------------------------------------------
# _from_pubspec_yaml
# ---------------------------------------------------------------------------


def test_from_pubspec_yaml_basic(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text(_PUBSPEC_YAML)
    deps = _from_pubspec_yaml(tmp_path / "pubspec.yaml")
    names = {d["name"] for d in deps}
    assert names == {"http", "provider", "lints"}


def test_from_pubspec_yaml_skips_sdk_and_path(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text(_PUBSPEC_YAML)
    deps = _from_pubspec_yaml(tmp_path / "pubspec.yaml")
    names = {d["name"] for d in deps}
    assert "flutter" not in names
    assert "flutter_test" not in names
    assert "local_pkg" not in names


def test_from_pubspec_yaml_version_spec(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text(_PUBSPEC_YAML)
    deps = _from_pubspec_yaml(tmp_path / "pubspec.yaml")
    http = next(d for d in deps if d["name"] == "http")
    assert http["version_spec"] == "^1.1.0"
    assert http["source_file"] == "pubspec.yaml"


def test_from_pubspec_yaml_empty(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text("name: empty_app\n")
    assert _from_pubspec_yaml(tmp_path / "pubspec.yaml") == []


# ---------------------------------------------------------------------------
# _from_pubspec_lock
# ---------------------------------------------------------------------------


def test_from_pubspec_lock_lookup(tmp_path: Path) -> None:
    (tmp_path / "pubspec.lock").write_text(_PUBSPEC_LOCK)
    assert _from_pubspec_lock("http", tmp_path) == "1.1.0"
    assert _from_pubspec_lock("async", tmp_path) == "2.11.0"


def test_from_pubspec_lock_missing_package(tmp_path: Path) -> None:
    (tmp_path / "pubspec.lock").write_text(_PUBSPEC_LOCK)
    assert _from_pubspec_lock("nonexistent", tmp_path) == ""


def test_from_pubspec_lock_no_file(tmp_path: Path) -> None:
    assert _from_pubspec_lock("http", tmp_path) == ""


# ---------------------------------------------------------------------------
# load_transitive_counts_dart
# ---------------------------------------------------------------------------


def test_load_transitive_counts_dart_always_empty(tmp_path: Path) -> None:
    (tmp_path / "pubspec.lock").write_text(_PUBSPEC_LOCK)
    assert load_transitive_counts_dart(tmp_path) == {}


# ---------------------------------------------------------------------------
# scan_dart
# ---------------------------------------------------------------------------


def test_scan_dart_basic(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text(_PUBSPEC_YAML)
    deps = scan_dart(tmp_path)
    names = {d["name"] for d in deps}
    assert "http" in names


def test_scan_dart_skips_dart_tool(tmp_path: Path) -> None:
    dart_tool = tmp_path / ".dart_tool"
    dart_tool.mkdir()
    (dart_tool / "pubspec.yaml").write_text("dependencies:\n  should_skip: ^1.0.0\n")
    (tmp_path / "pubspec.yaml").write_text("dependencies:\n  real_dep: ^1.0.0\n")
    deps = scan_dart(tmp_path)
    names = {d["name"] for d in deps}
    assert "real_dep" in names
    assert "should_skip" not in names


def test_scan_dart_empty_project(tmp_path: Path) -> None:
    assert scan_dart(tmp_path) == []


# ---------------------------------------------------------------------------
# compute_dart
# ---------------------------------------------------------------------------


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_basic(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("http", "1.0.0", "Pub")] = (0, 0, [])
    _osv_cache[("http", "1.1.0", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "http",
        "latest_version": "1.1.0",
        "published_by_version": {},
    }
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(name="http", version_spec="1.0.0", source_file="pubspec.yaml")
    result = compute_dart(dep, project_root=tmp_path)
    assert result["current_version"] == "1.0.0"
    assert result["latest_version"] == "1.1.0"
    assert result["version_jump"] == "minor"
    assert result["breaking_signals"] == []
    assert result["yanked"] is False


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_up_to_date(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("provider", "6.0.5", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "provider",
        "latest_version": "6.0.5",
        "published_by_version": {},
    }
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(
        name="provider", version_spec="6.0.5", source_file="pubspec.yaml"
    )
    result = compute_dart(dep, project_root=tmp_path)
    assert result["score"] == 0


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_with_cves(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("vuln_pkg", "1.0.0", "Pub")] = (2, 3, ["CWE-79"])
    _osv_cache[("vuln_pkg", "1.1.0", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "vuln_pkg",
        "latest_version": "1.1.0",
        "published_by_version": {},
    }
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(
        name="vuln_pkg", version_spec="1.0.0", source_file="pubspec.yaml"
    )
    result = compute_dart(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-79"]


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_unresolved_version(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo", "1.0.0", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "foo",
        "latest_version": "1.0.0",
        "published_by_version": {},
    }
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(name="foo", version_spec="any", source_file="pubspec.yaml")
    result = compute_dart(dep, project_root=tmp_path)
    assert result["current_version"] == "0.0.0"
    assert result["cve_current"] == -1


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_prefers_lockfile_version(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    (tmp_path / "pubspec.lock").write_text(_PUBSPEC_LOCK)
    mock_fetch.return_value = {
        "package": "http",
        "latest_version": "1.1.0",
        "published_by_version": {},
    }
    mock_license.return_value = None
    _osv_cache.clear()
    _osv_cache[("http", "1.1.0", "Pub")] = (0, 0, [])

    from scori._types import Dependency

    dep = Dependency(name="http", version_spec="^1.0.0", source_file="pubspec.yaml")
    result = compute_dart(dep, project_root=tmp_path)
    assert result["current_version"] == "1.1.0"


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_transitive_pts(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo", "1.0.0", "Pub")] = (0, 0, [])
    _osv_cache[("foo", "2.0.0", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "foo",
        "latest_version": "2.0.0",
        "published_by_version": {},
    }
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(name="foo", version_spec="1.0.0", source_file="pubspec.yaml")
    result = compute_dart(dep, transitive_affected=3, project_root=tmp_path)
    assert result["score"] == 59
    assert result["transitive_affected"] == 3


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_retracted_version_is_yanked(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo", "1.0.0", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "foo",
        "latest_version": "1.0.0",
        "published_by_version": {},
        "retracted_by_version": {"1.0.0": True},
    }
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(name="foo", version_spec="1.0.0", source_file="pubspec.yaml")
    result = compute_dart(dep, project_root=tmp_path)
    assert result["yanked"] is True


@patch("scori.dart._fetch_dart_license")
@patch("scori.dart._fetch_dart")
def test_compute_dart_includes_license(
    mock_fetch: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("http", "1.1.0", "Pub")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "http",
        "latest_version": "1.1.0",
        "published_by_version": {},
    }
    mock_license.return_value = "BSD-3-CLAUSE"

    from scori._types import Dependency

    dep = Dependency(name="http", version_spec="1.1.0", source_file="pubspec.yaml")
    result = compute_dart(dep, project_root=tmp_path)
    assert result["license"] == "BSD-3-CLAUSE"
    mock_license.assert_called_once_with("http")
