"""Tests for the C# / .NET (NuGet) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.dotnet import (
    _from_csproj,
    _from_packages_config,
    _pick_latest_version,
    _resolve_version_dotnet,
    compute_dotnet,
    load_transitive_counts_dotnet,
    scan_dotnet,
)
from scori.friction import _osv_cache

_CSPROJ_SDK_STYLE = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Serilog">
      <Version>2.12.0</Version>
    </PackageReference>
  </ItemGroup>
</Project>
"""

_CSPROJ_LEGACY = """<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="4.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
  </ItemGroup>
</Project>
"""

_PACKAGES_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net472" />
</packages>
"""


# ---------------------------------------------------------------------------
# _from_csproj
# ---------------------------------------------------------------------------


def test_from_csproj_attribute_version(tmp_path: Path) -> None:
    path = tmp_path / "App.csproj"
    path.write_text(_CSPROJ_SDK_STYLE)
    deps = _from_csproj(path)
    njson = next(d for d in deps if d["name"] == "Newtonsoft.Json")
    assert njson["version_spec"] == "13.0.1"
    assert njson["source_file"] == "App.csproj"


def test_from_csproj_nested_version_element(tmp_path: Path) -> None:
    path = tmp_path / "App.csproj"
    path.write_text(_CSPROJ_SDK_STYLE)
    deps = _from_csproj(path)
    serilog = next(d for d in deps if d["name"] == "Serilog")
    assert serilog["version_spec"] == "2.12.0"


def test_from_csproj_legacy_namespaced(tmp_path: Path) -> None:
    path = tmp_path / "Legacy.csproj"
    path.write_text(_CSPROJ_LEGACY)
    deps = _from_csproj(path)
    assert deps[0]["name"] == "Newtonsoft.Json"
    assert deps[0]["version_spec"] == "13.0.1"


def test_from_csproj_no_deps(tmp_path: Path) -> None:
    path = tmp_path / "Empty.csproj"
    path.write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>')
    assert _from_csproj(path) == []


# ---------------------------------------------------------------------------
# _from_packages_config
# ---------------------------------------------------------------------------


def test_from_packages_config_basic(tmp_path: Path) -> None:
    path = tmp_path / "packages.config"
    path.write_text(_PACKAGES_CONFIG)
    deps = _from_packages_config(path)
    assert deps[0]["name"] == "Newtonsoft.Json"
    assert deps[0]["version_spec"] == "13.0.1"
    assert deps[0]["source_file"] == "packages.config"


# ---------------------------------------------------------------------------
# scan_dotnet
# ---------------------------------------------------------------------------


def test_scan_dotnet_combines_csproj_and_packages_config(tmp_path: Path) -> None:
    (tmp_path / "App.csproj").write_text(_CSPROJ_SDK_STYLE)
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "packages.config").write_text(
        '<packages><package id="log4net" version="2.0.15" /></packages>'
    )
    deps = scan_dotnet(tmp_path)
    names = {d["name"] for d in deps}
    assert {"Newtonsoft.Json", "Serilog", "log4net"} <= names


def test_scan_dotnet_skips_bin_and_obj(tmp_path: Path) -> None:
    for skip_dir in ("bin", "obj"):
        d = tmp_path / skip_dir
        d.mkdir()
        (d / "Generated.csproj").write_text(
            '<Project><ItemGroup>'
            '<PackageReference Include="should.skip" Version="1.0.0" />'
            "</ItemGroup></Project>"
        )
    assert scan_dotnet(tmp_path) == []


def test_scan_dotnet_empty_project(tmp_path: Path) -> None:
    assert scan_dotnet(tmp_path) == []


# ---------------------------------------------------------------------------
# _resolve_version_dotnet
# ---------------------------------------------------------------------------


def test_resolve_version_dotnet_plain() -> None:
    assert _resolve_version_dotnet("13.0.1") == "13.0.1"


def test_resolve_version_dotnet_bracketed_range() -> None:
    assert _resolve_version_dotnet("[13.0.1]") == "13.0.1"


def test_resolve_version_dotnet_empty() -> None:
    assert _resolve_version_dotnet("") == "0.0.0"


# ---------------------------------------------------------------------------
# _pick_latest_version
# ---------------------------------------------------------------------------


def test_pick_latest_version_prefers_stable_over_prerelease() -> None:
    v = _pick_latest_version(["13.0.1", "13.0.2-beta1", "13.0.0"])
    assert v == "13.0.1"


def test_pick_latest_version_falls_back_to_prerelease() -> None:
    v = _pick_latest_version(["1.0.0-alpha", "1.0.0-beta"])
    assert v == "1.0.0-beta"


def test_pick_latest_version_empty_list() -> None:
    assert _pick_latest_version([]) == "0.0.0"


# ---------------------------------------------------------------------------
# load_transitive_counts_dotnet
# ---------------------------------------------------------------------------


def test_load_transitive_counts_dotnet_always_empty(tmp_path: Path) -> None:
    assert load_transitive_counts_dotnet(tmp_path) == {}


# ---------------------------------------------------------------------------
# compute_dotnet
# ---------------------------------------------------------------------------


@patch("scori.dotnet._dotnet_version_info")
@patch("scori.dotnet._fetch_dotnet")
def test_compute_dotnet_basic(
    mock_fetch: Any, mock_pub: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("Newtonsoft.Json", "12.0.0", "NuGet")] = (0, 0, [])
    _osv_cache[("Newtonsoft.Json", "13.0.1", "NuGet")] = (0, 0, [])
    mock_fetch.return_value = {
        "package_id": "Newtonsoft.Json",
        "latest_version": "13.0.1",
    }
    mock_pub.return_value = {"published": "", "listed": True}

    from scori._types import Dependency

    dep = Dependency(
        name="Newtonsoft.Json", version_spec="12.0.0", source_file="App.csproj"
    )
    result = compute_dotnet(dep)
    assert result["current_version"] == "12.0.0"
    assert result["latest_version"] == "13.0.1"
    assert result["version_jump"] == "major"
    assert result["breaking_signals"] == []
    assert result["yanked"] is False


@patch("scori.dotnet._dotnet_version_info")
@patch("scori.dotnet._fetch_dotnet")
def test_compute_dotnet_up_to_date(
    mock_fetch: Any, mock_pub: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("Serilog", "2.12.0", "NuGet")] = (0, 0, [])
    mock_fetch.return_value = {"package_id": "Serilog", "latest_version": "2.12.0"}
    mock_pub.return_value = {"published": "", "listed": True}

    from scori._types import Dependency

    dep = Dependency(name="Serilog", version_spec="2.12.0", source_file="App.csproj")
    result = compute_dotnet(dep)
    assert result["score"] == 0


@patch("scori.dotnet._dotnet_version_info")
@patch("scori.dotnet._fetch_dotnet")
def test_compute_dotnet_with_cves(
    mock_fetch: Any, mock_pub: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("vuln.pkg", "1.0.0", "NuGet")] = (2, 3, ["CWE-79"])
    _osv_cache[("vuln.pkg", "1.1.0", "NuGet")] = (0, 0, [])
    mock_fetch.return_value = {"package_id": "vuln.pkg", "latest_version": "1.1.0"}
    mock_pub.return_value = {"published": "", "listed": True}

    from scori._types import Dependency

    dep = Dependency(name="vuln.pkg", version_spec="1.0.0", source_file="App.csproj")
    result = compute_dotnet(dep)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-79"]


@patch("scori.dotnet._dotnet_version_info")
@patch("scori.dotnet._fetch_dotnet")
def test_compute_dotnet_unresolved_version(
    mock_fetch: Any, mock_pub: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo.bar", "1.0.0", "NuGet")] = (0, 0, [])
    mock_fetch.return_value = {"package_id": "foo.bar", "latest_version": "1.0.0"}
    mock_pub.return_value = {"published": "", "listed": True}

    from scori._types import Dependency

    dep = Dependency(name="foo.bar", version_spec="", source_file="App.csproj")
    result = compute_dotnet(dep)
    assert result["current_version"] == "0.0.0"
    assert result["cve_current"] == -1


@patch("scori.dotnet._dotnet_version_info")
@patch("scori.dotnet._fetch_dotnet")
def test_compute_dotnet_transitive_pts(
    mock_fetch: Any, mock_pub: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo.bar", "1.0.0", "NuGet")] = (0, 0, [])
    _osv_cache[("foo.bar", "2.0.0", "NuGet")] = (0, 0, [])
    mock_fetch.return_value = {"package_id": "foo.bar", "latest_version": "2.0.0"}
    mock_pub.return_value = {"published": "", "listed": True}

    from scori._types import Dependency

    dep = Dependency(name="foo.bar", version_spec="1.0.0", source_file="App.csproj")
    result = compute_dotnet(dep, transitive_affected=3)
    # jump=major=50, transitive=3*3=9 -> 59
    assert result["score"] == 59
    assert result["transitive_affected"] == 3


@patch("scori.dotnet._dotnet_version_info")
@patch("scori.dotnet._fetch_dotnet")
def test_compute_dotnet_unlisted_version_is_yanked(
    mock_fetch: Any, mock_info: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("foo.bar", "1.0.0", "NuGet")] = (0, 0, [])
    mock_fetch.return_value = {"package_id": "foo.bar", "latest_version": "1.0.0"}
    mock_info.return_value = {
        "published": "1900-01-01T00:00:00+00:00",
        "listed": False,
    }

    from scori._types import Dependency

    dep = Dependency(name="foo.bar", version_spec="1.0.0", source_file="App.csproj")
    result = compute_dotnet(dep)
    assert result["yanked"] is True
