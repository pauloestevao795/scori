"""Tests for the Lua (LuaRocks) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.lua import (
    _extract_dependencies_block,
    _from_rockspec,
    _lua_base_version,
    _parse_dep_string,
    _parse_lua_manifest,
    compute_lua,
    load_transitive_counts_lua,
    scan_lua,
)

_ROCKSPEC = """
package = "myrock"
version = "1.0-1"

source = {
   url = "git://github.com/example/myrock.git"
}

dependencies = {
   "lua >= 5.1",
   "luasocket >= 3.0",
   "inspect",
   "penlight ~> 1.5"
}

build = {
   type = "builtin"
}
"""

_MANIFEST_TEXT = """
commands = {}
modules = {}
repository = {
   inspect = {
      ["1.2-1"] = {
         {
            arch = "rockspec"
         }
      },
      ["3.1.3-0"] = {
         {
            arch = "rockspec"
         }
      }
   },
   ["15puzzle.nvim"] = {
      ["1.4.0-1"] = {
         {
            arch = "rockspec"
         }
      },
      ["main-1"] = {
         {
            arch = "rockspec"
         }
      }
   }
}
"""


# ---------------------------------------------------------------------------
# _parse_dep_string
# ---------------------------------------------------------------------------


def test_parse_dep_string_with_constraint() -> None:
    assert _parse_dep_string("luasocket >= 3.0") == ("luasocket", ">= 3.0")


def test_parse_dep_string_no_constraint() -> None:
    assert _parse_dep_string("inspect") == ("inspect", "")


def test_parse_dep_string_empty() -> None:
    assert _parse_dep_string("   ") is None


# ---------------------------------------------------------------------------
# _extract_dependencies_block / _from_rockspec
# ---------------------------------------------------------------------------


def test_extract_dependencies_block() -> None:
    block = _extract_dependencies_block(_ROCKSPEC)
    assert block.startswith("{")
    assert "luasocket" in block
    assert "build" not in block


def test_from_rockspec_basic(tmp_path: Path) -> None:
    path = tmp_path / "myrock-1.0-1.rockspec"
    path.write_text(_ROCKSPEC)
    deps = _from_rockspec(path)
    names = {d["name"] for d in deps}
    assert names == {"luasocket", "inspect", "penlight"}


def test_from_rockspec_skips_lua_interpreter(tmp_path: Path) -> None:
    path = tmp_path / "myrock-1.0-1.rockspec"
    path.write_text(_ROCKSPEC)
    deps = _from_rockspec(path)
    names = {d["name"] for d in deps}
    assert "lua" not in names


def test_from_rockspec_version_spec(tmp_path: Path) -> None:
    path = tmp_path / "myrock-1.0-1.rockspec"
    path.write_text(_ROCKSPEC)
    deps = _from_rockspec(path)
    luasocket = next(d for d in deps if d["name"] == "luasocket")
    assert luasocket["version_spec"] == ">= 3.0"
    assert luasocket["source_file"] == "myrock-1.0-1.rockspec"
    inspect = next(d for d in deps if d["name"] == "inspect")
    assert inspect["version_spec"] == ""


def test_from_rockspec_no_dependencies(tmp_path: Path) -> None:
    path = tmp_path / "empty-1.0-1.rockspec"
    path.write_text('package = "empty"\nversion = "1.0-1"\n')
    assert _from_rockspec(path) == []


# ---------------------------------------------------------------------------
# load_transitive_counts_lua
# ---------------------------------------------------------------------------


def test_load_transitive_counts_lua_always_empty(tmp_path: Path) -> None:
    assert load_transitive_counts_lua(tmp_path) == {}


# ---------------------------------------------------------------------------
# scan_lua
# ---------------------------------------------------------------------------


def test_scan_lua_basic(tmp_path: Path) -> None:
    (tmp_path / "myrock-1.0-1.rockspec").write_text(_ROCKSPEC)
    deps = scan_lua(tmp_path)
    assert len(deps) == 3


def test_scan_lua_skips_lua_modules_dir(tmp_path: Path) -> None:
    mod_dir = tmp_path / "lua_modules" / "some_lib"
    mod_dir.mkdir(parents=True)
    (mod_dir / "some_lib-1.0-1.rockspec").write_text(_ROCKSPEC)
    assert scan_lua(tmp_path) == []


def test_scan_lua_empty_project(tmp_path: Path) -> None:
    assert scan_lua(tmp_path) == []


# ---------------------------------------------------------------------------
# _parse_lua_manifest / _lua_base_version
# ---------------------------------------------------------------------------


def test_parse_lua_manifest_versions() -> None:
    result = _parse_lua_manifest(_MANIFEST_TEXT)
    assert result["inspect"] == ["1.2-1", "3.1.3-0"]


def test_parse_lua_manifest_dotted_package_name() -> None:
    result = _parse_lua_manifest(_MANIFEST_TEXT)
    assert result["15puzzle.nvim"] == ["1.4.0-1", "main-1"]


def test_parse_lua_manifest_no_repository() -> None:
    assert _parse_lua_manifest("commands = {}\nmodules = {}\n") == {}


def test_lua_base_version_strips_revision() -> None:
    assert _lua_base_version("1.2-1") == "1.2"
    assert _lua_base_version("3.1.1-0") == "3.1.1"


def test_lua_base_version_no_revision() -> None:
    assert _lua_base_version("main") == "main"


# ---------------------------------------------------------------------------
# compute_lua
# ---------------------------------------------------------------------------


@patch("scori.lua._fetch_lua")
def test_compute_lua_basic(mock_fetch: Any) -> None:
    mock_fetch.return_value = {"package": "inspect", "latest_version": "3.1.3"}

    from scori._types import Dependency

    dep = Dependency(name="inspect", version_spec=">= 2.0", source_file="x.rockspec")
    result = compute_lua(dep)
    assert result["name"] == "inspect"
    assert result["current_version"] == "2.0"
    assert result["latest_version"] == "3.1.3"
    assert result["version_jump"] == "major"
    assert result["cve_current"] == 0
    assert result["cve_latest"] == 0
    assert result["months_outdated"] == 0.0


@patch("scori.lua._fetch_lua")
def test_compute_lua_up_to_date(mock_fetch: Any) -> None:
    mock_fetch.return_value = {"package": "inspect", "latest_version": "3.1.3"}

    from scori._types import Dependency

    dep = Dependency(name="inspect", version_spec="3.1.3", source_file="x.rockspec")
    result = compute_lua(dep)
    assert result["score"] == 0


@patch("scori.lua._fetch_lua")
def test_compute_lua_unresolved_current(mock_fetch: Any) -> None:
    mock_fetch.return_value = {"package": "inspect", "latest_version": "3.1.3"}

    from scori._types import Dependency

    dep = Dependency(name="inspect", version_spec="", source_file="x.rockspec")
    result = compute_lua(dep)
    assert result["current_version"] == "0.0.0"
    assert result["version_jump"] == "unknown"
    assert result["cve_current"] == -1


@patch("scori.lua._fetch_lua")
def test_compute_lua_unknown_package(mock_fetch: Any) -> None:
    mock_fetch.return_value = {"package": "nonexistent", "latest_version": "0.0.0"}

    from scori._types import Dependency

    dep = Dependency(
        name="nonexistent", version_spec=">= 1.0", source_file="x.rockspec"
    )
    result = compute_lua(dep)
    assert result["version_jump"] == "unknown"
    assert result["score"] == 0


@patch("scori.lua._fetch_lua")
def test_compute_lua_transitive_affected(mock_fetch: Any) -> None:
    mock_fetch.return_value = {"package": "inspect", "latest_version": "3.1.3"}

    from scori._types import Dependency

    dep = Dependency(name="inspect", version_spec="2.0", source_file="x.rockspec")
    result = compute_lua(dep, transitive_affected=2)
    assert result["transitive_affected"] == 2
    assert result["score"] >= 6
