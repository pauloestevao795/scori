"""Tests for the Ruby (RubyGems) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.friction import _osv_cache
from scori.ruby import (
    _from_gemfile,
    _from_gemfile_lock,
    _parse_gemfile_lock,
    compute_ruby,
    load_transitive_counts_ruby,
    scan_ruby,
)

_GEMFILE_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    actioncable (7.0.4)
      actionpack (= 7.0.4)
      nio4r (~> 2.0)
    actionpack (7.0.4)
      actionview (= 7.0.4)
    actionview (7.0.4)
    nio4r (2.5.8)
    rails (7.0.4)
      actioncable (= 7.0.4)
      actionpack (= 7.0.4)

PLATFORMS
  ruby

DEPENDENCIES
  rails

BUNDLED WITH
   2.3.7
"""


# ---------------------------------------------------------------------------
# _from_gemfile
# ---------------------------------------------------------------------------


def test_from_gemfile_basic(tmp_path: Path) -> None:
    (tmp_path / "Gemfile").write_text(
        "source 'https://rubygems.org'\n\n"
        "gem 'rails', '7.0.4'\n"
        'gem "pg", "~> 1.1"\n'
    )
    deps = _from_gemfile(tmp_path / "Gemfile")
    names = {d["name"] for d in deps}
    assert names == {"rails", "pg"}
    rails = next(d for d in deps if d["name"] == "rails")
    assert rails["version_spec"] == "7.0.4"
    assert rails["source_file"] == "Gemfile"


def test_from_gemfile_no_version(tmp_path: Path) -> None:
    (tmp_path / "Gemfile").write_text("gem 'puma'\n")
    deps = _from_gemfile(tmp_path / "Gemfile")
    assert deps[0]["name"] == "puma"
    assert deps[0]["version_spec"] == ""


def test_from_gemfile_skips_git_source(tmp_path: Path) -> None:
    (tmp_path / "Gemfile").write_text(
        "gem 'rails', git: 'https://github.com/rails/rails'\ngem 'pg', '1.1.0'\n"
    )
    deps = _from_gemfile(tmp_path / "Gemfile")
    names = {d["name"] for d in deps}
    assert names == {"pg"}


def test_from_gemfile_skips_comments(tmp_path: Path) -> None:
    (tmp_path / "Gemfile").write_text("# gem 'rails', '7.0.4'\ngem 'pg', '1.1.0'\n")
    deps = _from_gemfile(tmp_path / "Gemfile")
    assert len(deps) == 1
    assert deps[0]["name"] == "pg"


def test_from_gemfile_ignores_require_option(tmp_path: Path) -> None:
    (tmp_path / "Gemfile").write_text("gem 'bootsnap', require: false\n")
    deps = _from_gemfile(tmp_path / "Gemfile")
    assert deps[0]["name"] == "bootsnap"
    assert deps[0]["version_spec"] == ""


# ---------------------------------------------------------------------------
# _parse_gemfile_lock
# ---------------------------------------------------------------------------


def test_parse_gemfile_lock_versions() -> None:
    versions, _ = _parse_gemfile_lock(_GEMFILE_LOCK)
    assert versions["rails"] == "7.0.4"
    assert versions["nio4r"] == "2.5.8"


def test_parse_gemfile_lock_reverse_deps() -> None:
    _, reverse = _parse_gemfile_lock(_GEMFILE_LOCK)
    # actionpack is depended on by actioncable and rails -> 2
    assert reverse["actionpack"] == 2
    # nio4r is depended on by actioncable only -> 1
    assert reverse["nio4r"] == 1
    # actionview depended on by actionpack only -> 1
    assert reverse["actionview"] == 1


def test_parse_gemfile_lock_no_specs() -> None:
    versions, reverse = _parse_gemfile_lock("PLATFORMS\n  ruby\n")
    assert versions == {}
    assert reverse == {}


# ---------------------------------------------------------------------------
# _from_gemfile_lock / load_transitive_counts_ruby
# ---------------------------------------------------------------------------


def test_from_gemfile_lock_lookup(tmp_path: Path) -> None:
    (tmp_path / "Gemfile.lock").write_text(_GEMFILE_LOCK)
    assert _from_gemfile_lock("rails", tmp_path) == "7.0.4"
    assert _from_gemfile_lock("nonexistent", tmp_path) == ""


def test_load_transitive_counts_ruby(tmp_path: Path) -> None:
    (tmp_path / "Gemfile.lock").write_text(_GEMFILE_LOCK)
    counts = load_transitive_counts_ruby(tmp_path)
    assert counts["actionpack"] == 2


def test_load_transitive_counts_ruby_no_lockfile(tmp_path: Path) -> None:
    assert load_transitive_counts_ruby(tmp_path) == {}


# ---------------------------------------------------------------------------
# scan_ruby
# ---------------------------------------------------------------------------


def test_scan_ruby_basic(tmp_path: Path) -> None:
    (tmp_path / "Gemfile").write_text("gem 'rails', '7.0.4'\ngem 'pg', '1.1.0'\n")
    deps = scan_ruby(tmp_path)
    names = {d["name"] for d in deps}
    assert names == {"rails", "pg"}


def test_scan_ruby_skips_vendor(tmp_path: Path) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "Gemfile").write_text("gem 'should_skip', '1.0.0'\n")
    (tmp_path / "Gemfile").write_text("gem 'real_dep', '1.0.0'\n")
    deps = scan_ruby(tmp_path)
    names = {d["name"] for d in deps}
    assert "real_dep" in names
    assert "should_skip" not in names


def test_scan_ruby_empty_project(tmp_path: Path) -> None:
    assert scan_ruby(tmp_path) == []


# ---------------------------------------------------------------------------
# compute_ruby
# ---------------------------------------------------------------------------


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_basic(mock_fetch: Any, mock_yanked: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("rails", "7.0.0", "RubyGems")] = (0, 0, [])
    _osv_cache[("rails", "7.1.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "rails",
        "latest_version": "7.1.0",
        "created_by_version": {},
    }
    mock_yanked.return_value = False

    from scori._types import Dependency

    dep = Dependency(name="rails", version_spec="7.0.0", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["current_version"] == "7.0.0"
    assert result["latest_version"] == "7.1.0"
    assert result["version_jump"] == "minor"
    assert result["breaking_signals"] == []
    assert result["yanked"] is False


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_includes_license(
    mock_fetch: Any, mock_yanked: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("rails", "7.0.0", "RubyGems")] = (0, 0, [])
    _osv_cache[("rails", "7.1.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "rails",
        "latest_version": "7.1.0",
        "created_by_version": {},
        "licenses_by_version": {"7.0.0": "MIT"},
    }
    mock_yanked.return_value = False

    from scori._types import Dependency

    dep = Dependency(name="rails", version_spec="7.0.0", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["license"] == "MIT"


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_up_to_date(
    mock_fetch: Any, mock_yanked: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("pg", "1.1.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "pg",
        "latest_version": "1.1.0",
        "created_by_version": {},
    }
    mock_yanked.return_value = False

    from scori._types import Dependency

    dep = Dependency(name="pg", version_spec="1.1.0", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["score"] == 0


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_with_cves(
    mock_fetch: Any, mock_yanked: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("vuln_gem", "1.0.0", "RubyGems")] = (2, 3, ["CWE-79"])
    _osv_cache[("vuln_gem", "1.1.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "vuln_gem",
        "latest_version": "1.1.0",
        "created_by_version": {},
    }
    mock_yanked.return_value = False

    from scori._types import Dependency

    dep = Dependency(name="vuln_gem", version_spec="1.0.0", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-79"]


@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_unresolved_version(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("foo", "1.0.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "foo",
        "latest_version": "1.0.0",
        "created_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(name="foo", version_spec="", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["current_version"] == "0.0.0"
    assert result["cve_current"] == -1


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_prefers_lockfile_version(
    mock_fetch: Any, mock_yanked: Any, tmp_path: Path
) -> None:
    (tmp_path / "Gemfile.lock").write_text(_GEMFILE_LOCK)
    mock_fetch.return_value = {
        "gem": "rails",
        "latest_version": "7.1.0",
        "created_by_version": {},
    }
    mock_yanked.return_value = False
    _osv_cache.clear()
    _osv_cache[("rails", "7.0.4", "RubyGems")] = (0, 0, [])
    _osv_cache[("rails", "7.1.0", "RubyGems")] = (0, 0, [])

    from scori._types import Dependency

    # Gemfile declares no pin, but lockfile resolved 7.0.4
    dep = Dependency(name="rails", version_spec="", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["current_version"] == "7.0.4"


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_transitive_pts(
    mock_fetch: Any, mock_yanked: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo", "1.0.0", "RubyGems")] = (0, 0, [])
    _osv_cache[("foo", "2.0.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "foo",
        "latest_version": "2.0.0",
        "created_by_version": {},
    }
    mock_yanked.return_value = False

    from scori._types import Dependency

    dep = Dependency(name="foo", version_spec="1.0.0", source_file="Gemfile")
    result = compute_ruby(dep, transitive_affected=3, project_root=tmp_path)
    assert result["score"] == 59
    assert result["transitive_affected"] == 3


@patch("scori.ruby._ruby_is_yanked")
@patch("scori.ruby._fetch_ruby")
def test_compute_ruby_yanked_version_adds_points(
    mock_fetch: Any, mock_yanked: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo", "1.0.0", "RubyGems")] = (0, 0, [])
    mock_fetch.return_value = {
        "gem": "foo",
        "latest_version": "1.0.0",
        "created_by_version": {},
    }
    mock_yanked.return_value = True

    from scori._types import Dependency

    dep = Dependency(name="foo", version_spec="1.0.0", source_file="Gemfile")
    result = compute_ruby(dep, project_root=tmp_path)
    assert result["yanked"] is True
    assert result["score"] == 5


def test_ruby_is_yanked_skips_lookup_when_version_known() -> None:
    """A version present in the bulk versions list is never yanked — no HTTP
    lookup needed (an unmocked request here would fail this test if made)."""
    from scori.ruby import _ruby_is_yanked

    assert _ruby_is_yanked("foo", "1.0.0", {"1.0.0": "2020-01-01T00:00:00Z"}) is False


@patch("scori.ruby.requests.get")
def test_ruby_is_yanked_queries_v2_endpoint_when_version_missing(
    mock_get: Any,
) -> None:
    from scori.ruby import _ruby_is_yanked, _ruby_yanked_cache

    _ruby_yanked_cache.clear()
    mock_get.return_value.ok = True
    mock_get.return_value.json.return_value = {"yanked": True}

    assert _ruby_is_yanked("foo", "9.9.9", {}) is True
    mock_get.assert_called_once()
    assert "foo/versions/9.9.9" in mock_get.call_args[0][0]
