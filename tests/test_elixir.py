"""Tests for the Elixir (Hex.pm/Mix) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.elixir import (
    _extract_deps_block,
    _extract_version_spec_elixir,
    _find_dep_tuples,
    _from_mix_exs,
    _from_mix_lock,
    _parse_mix_lock,
    compute_elixir,
    load_transitive_counts_elixir,
    scan_elixir,
)
from scori.friction import _osv_cache

_MIX_EXS = """
defmodule MyApp.MixProject do
  use Mix.Project

  def project do
    [app: :my_app, version: "0.1.0", deps: deps()]
  end

  defp deps do
    [
      {:phoenix, "~> 1.7.0"},
      {:jason, "~> 1.0"},
      {:ecto_sql, ">= 3.9.0 and < 4.0.0", only: :test},
      {:my_local, path: "../my_local"},
      {:my_git_dep, git: "https://github.com/foo/bar.git"},
      {:dialyxir, "~> 1.0", only: [:dev], runtime: false}
    ]
  end
end
"""

_MIX_LOCK = """%{
  "jason": {:hex, :jason, "1.4.1", "e855e32d...", [:mix], [], "hexpm", "aabb"},
  "phoenix": {:hex, :phoenix, "1.7.10", "deadbeef...", [:mix], [
    {:jason, "~> 1.0", [hex: :jason, repo: "hexpm", optional: true]},
    {:plug, "~> 1.14", [hex: :plug, repo: "hexpm", optional: false]}
  ], "hexpm", "ccdd"},
  "plug": {:hex, :plug, "1.15.2", "feedface...", [:mix], [], "hexpm", "eeff"},
  "my_git_dep": {:git, "https://github.com/foo/bar.git", "abc123", []},
}
"""


# ---------------------------------------------------------------------------
# _find_dep_tuples / _extract_version_spec_elixir
# ---------------------------------------------------------------------------


def test_find_dep_tuples_count() -> None:
    block = _extract_deps_block(_MIX_EXS)
    tuples = _find_dep_tuples(block)
    assert len(tuples) == 6


def test_extract_version_spec_plain() -> None:
    assert _extract_version_spec_elixir('{:jason, "~> 1.0"}') == "~> 1.0"


def test_extract_version_spec_range() -> None:
    body = '{:ecto_sql, ">= 3.9.0 and < 4.0.0", only: :test}'
    assert _extract_version_spec_elixir(body) == ">= 3.9.0 and < 4.0.0"


def test_extract_version_spec_path_skipped() -> None:
    assert _extract_version_spec_elixir('{:my_local, path: "../my_local"}') == ""


def test_extract_version_spec_git_skipped() -> None:
    body = '{:my_git_dep, git: "https://github.com/foo/bar.git"}'
    assert _extract_version_spec_elixir(body) == ""


# ---------------------------------------------------------------------------
# _extract_deps_block / _from_mix_exs
# ---------------------------------------------------------------------------


def test_extract_deps_block_isolates_function() -> None:
    block = _extract_deps_block(_MIX_EXS)
    assert block.startswith("[")
    assert block.endswith("]")
    assert "phoenix" in block


def test_from_mix_exs_basic(tmp_path: Path) -> None:
    (tmp_path / "mix.exs").write_text(_MIX_EXS)
    deps = _from_mix_exs(tmp_path / "mix.exs")
    names = {d["name"] for d in deps}
    assert names == {"phoenix", "jason", "ecto_sql", "dialyxir"}


def test_from_mix_exs_skips_path_and_git(tmp_path: Path) -> None:
    (tmp_path / "mix.exs").write_text(_MIX_EXS)
    deps = _from_mix_exs(tmp_path / "mix.exs")
    names = {d["name"] for d in deps}
    assert "my_local" not in names
    assert "my_git_dep" not in names


def test_from_mix_exs_version_spec(tmp_path: Path) -> None:
    (tmp_path / "mix.exs").write_text(_MIX_EXS)
    deps = _from_mix_exs(tmp_path / "mix.exs")
    phoenix = next(d for d in deps if d["name"] == "phoenix")
    assert phoenix["version_spec"] == "~> 1.7.0"
    assert phoenix["source_file"] == "mix.exs"


def test_from_mix_exs_no_deps_function(tmp_path: Path) -> None:
    (tmp_path / "mix.exs").write_text("defmodule Empty.MixProject do\nend\n")
    assert _from_mix_exs(tmp_path / "mix.exs") == []


# ---------------------------------------------------------------------------
# _parse_mix_lock / _from_mix_lock
# ---------------------------------------------------------------------------


def test_parse_mix_lock_versions() -> None:
    versions, _ = _parse_mix_lock(_MIX_LOCK)
    assert versions["jason"] == "1.4.1"
    assert versions["phoenix"] == "1.7.10"
    assert versions["plug"] == "1.15.2"


def test_parse_mix_lock_skips_git_entries() -> None:
    versions, _ = _parse_mix_lock(_MIX_LOCK)
    assert "my_git_dep" not in versions


def test_parse_mix_lock_transitive_counts() -> None:
    _, reverse_deps = _parse_mix_lock(_MIX_LOCK)
    assert reverse_deps["jason"] == 1
    assert reverse_deps["plug"] == 1
    assert "hex" not in reverse_deps
    assert "phoenix" not in reverse_deps


def test_from_mix_lock(tmp_path: Path) -> None:
    (tmp_path / "mix.lock").write_text(_MIX_LOCK)
    assert _from_mix_lock("jason", tmp_path) == "1.4.1"


def test_from_mix_lock_missing(tmp_path: Path) -> None:
    (tmp_path / "mix.lock").write_text(_MIX_LOCK)
    assert _from_mix_lock("nonexistent", tmp_path) == ""


# ---------------------------------------------------------------------------
# load_transitive_counts_elixir
# ---------------------------------------------------------------------------


def test_load_transitive_counts_elixir(tmp_path: Path) -> None:
    (tmp_path / "mix.lock").write_text(_MIX_LOCK)
    counts = load_transitive_counts_elixir(tmp_path)
    assert counts["jason"] == 1
    assert counts["plug"] == 1


def test_load_transitive_counts_elixir_no_lockfile(tmp_path: Path) -> None:
    assert load_transitive_counts_elixir(tmp_path) == {}


# ---------------------------------------------------------------------------
# scan_elixir
# ---------------------------------------------------------------------------


def test_scan_elixir_basic(tmp_path: Path) -> None:
    (tmp_path / "mix.exs").write_text(_MIX_EXS)
    deps = scan_elixir(tmp_path)
    assert len(deps) == 4


def test_scan_elixir_skips_deps_dir(tmp_path: Path) -> None:
    deps_dir = tmp_path / "deps" / "some_lib"
    deps_dir.mkdir(parents=True)
    (deps_dir / "mix.exs").write_text(_MIX_EXS)
    assert scan_elixir(tmp_path) == []


def test_scan_elixir_empty_project(tmp_path: Path) -> None:
    assert scan_elixir(tmp_path) == []


# ---------------------------------------------------------------------------
# compute_elixir
# ---------------------------------------------------------------------------


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_basic(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("jason", "1.0.0", "Hex")] = (0, 0, [])
    _osv_cache[("jason", "1.4.1", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "jason",
        "latest_version": "1.4.1",
        "published_by_version": {},
        "retired_versions": [],
    }

    from scori._types import Dependency

    dep = Dependency(name="jason", version_spec="1.0.0", source_file="mix.exs")
    result = compute_elixir(dep, project_root=tmp_path)
    assert result["name"] == "jason"
    assert result["current_version"] == "1.0.0"
    assert result["latest_version"] == "1.4.1"
    assert result["version_jump"] == "minor"
    assert result["yanked"] is False


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_up_to_date(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("jason", "1.4.1", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "jason",
        "latest_version": "1.4.1",
        "published_by_version": {},
        "retired_versions": [],
    }

    from scori._types import Dependency

    dep = Dependency(name="jason", version_spec="1.4.1", source_file="mix.exs")
    result = compute_elixir(dep, project_root=tmp_path)
    assert result["score"] == 0


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_with_cves(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("phoenix", "1.0.0", "Hex")] = (2, 3, ["CWE-770"])
    _osv_cache[("phoenix", "1.7.10", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "phoenix",
        "latest_version": "1.7.10",
        "published_by_version": {},
        "retired_versions": [],
    }

    from scori._types import Dependency

    dep = Dependency(name="phoenix", version_spec="1.0.0", source_file="mix.exs")
    result = compute_elixir(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-770"]


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_unresolved_version(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("unknown_pkg", "0.0.0", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "unknown_pkg",
        "latest_version": "0.0.0",
        "published_by_version": {},
        "retired_versions": [],
    }

    from scori._types import Dependency

    dep = Dependency(name="unknown_pkg", version_spec="", source_file="mix.exs")
    result = compute_elixir(dep, project_root=tmp_path)
    assert result["current_version"] == "0.0.0"
    assert result["version_jump"] == "unknown"
    assert result["cve_current"] == -1


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_yanked(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("old_pkg", "1.0.0", "Hex")] = (0, 0, [])
    _osv_cache[("old_pkg", "2.0.0", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "old_pkg",
        "latest_version": "2.0.0",
        "published_by_version": {},
        "retired_versions": ["1.0.0"],
    }

    from scori._types import Dependency

    dep = Dependency(name="old_pkg", version_spec="1.0.0", source_file="mix.exs")
    result = compute_elixir(dep, project_root=tmp_path)
    assert result["yanked"] is True


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_prefers_lockfile_version(
    mock_fetch: Any, tmp_path: Path
) -> None:
    (tmp_path / "mix.lock").write_text(_MIX_LOCK)
    _osv_cache.clear()
    _osv_cache[("jason", "1.4.1", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "jason",
        "latest_version": "1.4.1",
        "published_by_version": {},
        "retired_versions": [],
    }

    from scori._types import Dependency

    dep = Dependency(name="jason", version_spec="~> 1.0", source_file="mix.exs")
    result = compute_elixir(dep, project_root=tmp_path)
    assert result["current_version"] == "1.4.1"


@patch("scori.elixir._fetch_elixir")
def test_compute_elixir_transitive_affected(mock_fetch: Any, tmp_path: Path) -> None:
    _osv_cache.clear()
    _osv_cache[("jason", "1.0.0", "Hex")] = (0, 0, [])
    _osv_cache[("jason", "1.4.1", "Hex")] = (0, 0, [])
    mock_fetch.return_value = {
        "package": "jason",
        "latest_version": "1.4.1",
        "published_by_version": {},
        "retired_versions": [],
    }

    from scori._types import Dependency

    dep = Dependency(name="jason", version_spec="1.0.0", source_file="mix.exs")
    result = compute_elixir(dep, transitive_affected=2, project_root=tmp_path)
    assert result["transitive_affected"] == 2
    assert result["score"] >= 6
