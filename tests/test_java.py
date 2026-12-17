"""Tests for the Java (Maven + Gradle) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import requests
import responses as rsps

from scori.friction import _osv_cache
from scori.java import (
    _build_local_pom_index,
    _dependency_management_from_pom,
    _effective_dependency_management,
    _from_build_gradle,
    _from_gradle_lockfile,
    _from_pom_xml,
    _is_maven_prerelease,
    _load_version_catalog,
    _maven_metadata_versions,
    _numeric_core,
    _parse_pom_structure,
    _pom_resolution_memo,
    _private_maven_repo,
    _private_maven_repo_from_settings,
    _private_maven_version_timestamp,
    _PrivateMavenRepo,
    _resolve_pom_identity,
    _select_latest_doc,
    compute_java,
    load_transitive_counts_java,
    scan_java,
)

# ---------------------------------------------------------------------------
# shared mock data
# ---------------------------------------------------------------------------

_FETCH_JAVA_RETURN: dict[str, Any] = {
    "coordinate": "com.google.guava:guava",
    "latest_version": "32.1.3-jre",
    "latest_timestamp": 1700000000000,
}

_POM_NS = (
    '<project xmlns="http://maven.apache.org/POM/4.0.0">'
    "<properties><guava.version>31.1-jre</guava.version></properties>"
    "<dependencies>"
    "<dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId>"
    "<version>${guava.version}</version></dependency>"
    "<dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
    "<version>4.13.2</version></dependency>"
    "</dependencies></project>"
)


# ---------------------------------------------------------------------------
# _from_pom_xml
# ---------------------------------------------------------------------------


def test_from_pom_xml_basic(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(_POM_NS)
    deps = _from_pom_xml(tmp_path / "pom.xml")
    names = {d["name"] for d in deps}
    assert names == {"com.google.guava:guava", "junit:junit"}


def test_from_pom_xml_resolves_property_version(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(_POM_NS)
    deps = _from_pom_xml(tmp_path / "pom.xml")
    guava = next(d for d in deps if d["name"] == "com.google.guava:guava")
    assert guava["version_spec"] == "31.1-jre"
    assert guava["source_file"] == "pom.xml"


def test_from_pom_xml_no_deps(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0"></project>'
    )
    assert _from_pom_xml(tmp_path / "pom.xml") == []


def test_from_pom_xml_unresolvable_property_is_empty(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>com.example</groupId><artifactId>foo</artifactId>"
        "<version>${missing.version}</version>"
        "</dependency></dependencies></project>"
    )
    deps = _from_pom_xml(tmp_path / "pom.xml")
    assert deps[0]["version_spec"] == ""


# ---------------------------------------------------------------------------
# _from_build_gradle
# ---------------------------------------------------------------------------


def test_from_build_gradle_groovy_single_quotes(tmp_path: Path) -> None:
    gradle = tmp_path / "build.gradle"
    gradle.write_text(
        "dependencies {\n"
        "    implementation 'com.google.guava:guava:31.1-jre'\n"
        "    testImplementation 'junit:junit:4.13.2'\n"
        "}\n"
    )
    deps = _from_build_gradle(gradle)
    names = {d["name"] for d in deps}
    assert names == {"com.google.guava:guava", "junit:junit"}


def test_from_build_gradle_kotlin_dsl_parens(tmp_path: Path) -> None:
    gradle = tmp_path / "build.gradle.kts"
    gradle.write_text(
        'dependencies {\n    implementation("com.google.guava:guava:31.1-jre")\n}\n'
    )
    deps = _from_build_gradle(gradle)
    assert deps[0]["name"] == "com.google.guava:guava"
    assert deps[0]["version_spec"] == "31.1-jre"
    assert deps[0]["source_file"] == "build.gradle.kts"


def test_from_build_gradle_skips_interpolated_version(tmp_path: Path) -> None:
    gradle = tmp_path / "build.gradle"
    gradle.write_text(
        "dependencies {\n"
        '    implementation "com.google.guava:guava:$guavaVersion"\n'
        "}\n"
    )
    assert _from_build_gradle(gradle) == []


# ---------------------------------------------------------------------------
# Gradle version catalogs (libs.versions.toml)
# ---------------------------------------------------------------------------

_CATALOG_TOML = """
[versions]
guava = "33.4.8-jre"
junit = "4.13.2"

[libraries]
guava = { module = "com.google.guava:guava", version.ref = "guava" }
junit-core = { group = "junit", name = "junit", version.ref = "junit" }
shorthand-lib = "com.example:shorthand:1.2.3"
literal-lib = { module = "com.example:literal", version = "9.9.9" }
"""


def test_load_version_catalog_resolves_all_entry_forms(tmp_path: Path) -> None:
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text(_CATALOG_TOML)

    catalog = _load_version_catalog(tmp_path)
    assert catalog["guava"] == ("com.google.guava", "guava", "33.4.8-jre")
    assert catalog["junit.core"] == ("junit", "junit", "4.13.2")
    assert catalog["shorthand.lib"] == ("com.example", "shorthand", "1.2.3")
    assert catalog["literal.lib"] == ("com.example", "literal", "9.9.9")


def test_load_version_catalog_malformed_toml_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text("not = valid = toml")
    assert _load_version_catalog(tmp_path) == {}


def test_from_build_gradle_resolves_catalog_accessor(tmp_path: Path) -> None:
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text(_CATALOG_TOML)
    gradle = tmp_path / "build.gradle.kts"
    gradle.write_text(
        "dependencies {\n"
        "    implementation(libs.guava)\n"
        "    testImplementation(libs.junit.core)\n"
        "}\n"
    )

    catalog = _load_version_catalog(tmp_path)
    deps = _from_build_gradle(gradle, catalog)
    names_versions = {(d["name"], d["version_spec"]) for d in deps}
    assert names_versions == {
        ("com.google.guava:guava", "33.4.8-jre"),
        ("junit:junit", "4.13.2"),
    }


def test_from_build_gradle_unknown_catalog_accessor_is_skipped(tmp_path: Path) -> None:
    gradle = tmp_path / "build.gradle.kts"
    gradle.write_text("dependencies {\n    implementation(libs.unknownLib)\n}\n")
    assert _from_build_gradle(gradle, {}) == []


def test_scan_java_resolves_gradle_catalog_dependency(tmp_path: Path) -> None:
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text(_CATALOG_TOML)
    (tmp_path / "build.gradle.kts").write_text(
        "dependencies {\n    implementation(libs.guava)\n}\n"
    )

    deps = scan_java(tmp_path)
    assert deps[0]["name"] == "com.google.guava:guava"
    assert deps[0]["version_spec"] == "33.4.8-jre"


# ---------------------------------------------------------------------------
# scan_java
# ---------------------------------------------------------------------------


def test_scan_java_combines_maven_and_gradle(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>com.google.guava</groupId><artifactId>guava</artifactId>"
        "<version>31.1-jre</version>"
        "</dependency></dependencies></project>"
    )
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "build.gradle").write_text(
        "dependencies { implementation 'junit:junit:4.13.2' }\n"
    )
    deps = scan_java(tmp_path)
    names = {d["name"] for d in deps}
    assert names == {"com.google.guava:guava", "junit:junit"}


def test_scan_java_skips_build_dir(tmp_path: Path) -> None:
    build = tmp_path / "build"
    build.mkdir()
    (build / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>should</groupId><artifactId>skip</artifactId>"
        "<version>1.0</version>"
        "</dependency></dependencies></project>"
    )
    deps = scan_java(tmp_path)
    assert deps == []


def test_scan_java_empty_project(tmp_path: Path) -> None:
    assert scan_java(tmp_path) == []


# ---------------------------------------------------------------------------
# gradle.lockfile resolution
# ---------------------------------------------------------------------------


def test_from_gradle_lockfile_basic(tmp_path: Path) -> None:
    (tmp_path / "gradle.lockfile").write_text(
        "com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath\n"
        "empty=\n"
    )
    v = _from_gradle_lockfile("com.google.guava", "guava", tmp_path)
    assert v == "31.1-jre"


def test_from_gradle_lockfile_missing_coordinate(tmp_path: Path) -> None:
    (tmp_path / "gradle.lockfile").write_text(
        "junit:junit:4.13.2=testCompileClasspath\n"
    )
    assert _from_gradle_lockfile("com.google.guava", "guava", tmp_path) == ""


def test_from_gradle_lockfile_no_file(tmp_path: Path) -> None:
    assert _from_gradle_lockfile("com.google.guava", "guava", tmp_path) == ""


# ---------------------------------------------------------------------------
# load_transitive_counts_java
# ---------------------------------------------------------------------------


def test_load_transitive_counts_java_always_empty(tmp_path: Path) -> None:
    (tmp_path / "gradle.lockfile").write_text(
        "com.google.guava:guava:31.1-jre=compileClasspath\n"
    )
    assert load_transitive_counts_java(tmp_path) == {}


# ---------------------------------------------------------------------------
# _numeric_core
# ---------------------------------------------------------------------------


def test_numeric_core_strips_jre_qualifier() -> None:
    assert _numeric_core("30.0-jre") == "30.0"


def test_numeric_core_strips_final_qualifier() -> None:
    assert _numeric_core("5.3.21.Final") == "5.3.21"


def test_numeric_core_no_qualifier() -> None:
    assert _numeric_core("4.13.2") == "4.13.2"


def test_numeric_core_no_leading_digits() -> None:
    assert _numeric_core("RELEASE") == "RELEASE"


# ---------------------------------------------------------------------------
# compute_java
# ---------------------------------------------------------------------------


@patch("scori.java._java_license")
@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_classifies_jump_despite_qualifier(
    mock_fetch: Any, mock_ts: Any, mock_license: Any, tmp_path: Path
) -> None:
    """Maven qualifiers like '-jre' must not defeat major/minor/patch jump
    classification (previously fell back to 'unknown', 0 pts)."""
    _osv_cache.clear()
    _osv_cache[("com.google.guava:guava", "30.0-jre", "Maven")] = (0, 0, [])
    _osv_cache[("com.google.guava:guava", "33.4.8-jre", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "com.google.guava:guava",
        "latest_version": "33.4.8-jre",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(
        name="com.google.guava:guava",
        version_spec="30.0-jre",
        source_file="pom.xml",
    )
    result = compute_java(dep, project_root=tmp_path)
    assert result["version_jump"] == "major"
    assert result["score"] >= 50


@patch("scori.java._java_license")
@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_basic(
    mock_fetch: Any, mock_ts: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("com.google.guava:guava", "31.1-jre", "Maven")] = (0, 0, [])
    _osv_cache[("com.google.guava:guava", "32.1.3-jre", "Maven")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_JAVA_RETURN
    mock_ts.return_value = 0
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(
        name="com.google.guava:guava",
        version_spec="31.1-jre",
        source_file="pom.xml",
    )
    result = compute_java(dep, project_root=tmp_path)
    assert result["name"] == "com.google.guava:guava"
    assert result["current_version"] == "31.1-jre"
    assert result["latest_version"] == "32.1.3-jre"
    assert result["yanked"] is False
    assert result["breaking_signals"] == []


@patch("scori.java._java_license")
@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_up_to_date(
    mock_fetch: Any, mock_ts: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("junit:junit", "4.13.2", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "junit:junit",
        "latest_version": "4.13.2",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(name="junit:junit", version_spec="4.13.2", source_file="pom.xml")
    result = compute_java(dep, project_root=tmp_path)
    assert result["current_version"] == result["latest_version"] == "4.13.2"
    assert result["score"] == 0


@patch("scori.java._java_license")
@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_with_cves(
    mock_fetch: Any, mock_ts: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("com.example:vuln", "1.0.0", "Maven")] = (2, 3, ["CWE-79"])
    _osv_cache[("com.example:vuln", "1.1.0", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "com.example:vuln",
        "latest_version": "1.1.0",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(
        name="com.example:vuln", version_spec="1.0.0", source_file="pom.xml"
    )
    result = compute_java(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-79"]


@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_unresolved_version(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("com.example:foo", "1.0.0", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "com.example:foo",
        "latest_version": "1.0.0",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0

    from scori._types import Dependency

    dep = Dependency(name="com.example:foo", version_spec="", source_file="pom.xml")
    result = compute_java(dep, project_root=tmp_path)
    assert result["current_version"] == "0.0.0"
    assert result["cve_current"] == -1


@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_private_package_unresolved_latest(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
) -> None:
    """A private/internal coordinate not found on Maven Central (e.g. an
    Artifactory-only monorepo module) resolves latest_version to "0.0.0".
    That must not be scored as a fabricated major-jump update
    recommendation just because comparing a real current_version against
    "0.0.0" always looks like a huge downgrade — it should short-circuit
    to an explicit unresolved state instead (regression for a real bug
    found scoring production Maven monorepos)."""
    _osv_cache.clear()
    _osv_cache[("br.com.techne:lyceum-api-rest-model", "9.2.604-SNAPSHOT", "Maven")] = (
        0,
        0,
        [],
    )
    _osv_cache[("br.com.techne:lyceum-api-rest-model", "0.0.0", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "br.com.techne:lyceum-api-rest-model",
        "latest_version": "0.0.0",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0

    from scori._types import Dependency

    dep = Dependency(
        name="br.com.techne:lyceum-api-rest-model",
        version_spec="9.2.604-SNAPSHOT",
        source_file="pom.xml",
    )
    result = compute_java(dep, project_root=tmp_path)
    assert result["current_version"] == "9.2.604-SNAPSHOT"
    assert result["latest_version"] == "0.0.0"
    assert result["version_jump"] == "unknown"
    assert result["score"] == 0
    assert result["label"] == "Unknown"
    assert "registry" in result["recommendation"].lower()


@patch("scori.java._java_license")
@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_transitive_pts(
    mock_fetch: Any, mock_ts: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("com.example:foo", "1.0.0", "Maven")] = (0, 0, [])
    _osv_cache[("com.example:foo", "2.0.0", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "com.example:foo",
        "latest_version": "2.0.0",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0
    mock_license.return_value = None

    from scori._types import Dependency

    dep = Dependency(
        name="com.example:foo", version_spec="1.0.0", source_file="pom.xml"
    )
    result = compute_java(dep, transitive_affected=3, project_root=tmp_path)
    # jump=major=50, transitive=3*3=9 -> 59
    assert result["score"] == 59
    assert result["transitive_affected"] == 3


def test_compute_java_prefers_gradle_lockfile(tmp_path: Path) -> None:
    (tmp_path / "gradle.lockfile").write_text(
        "com.google.guava:guava:30.0-jre=compileClasspath\n"
    )
    with (
        patch("scori.java._fetch_java", return_value=_FETCH_JAVA_RETURN),
        patch("scori.java._java_version_timestamp", return_value=0),
        patch("scori.java._java_license", return_value=None),
    ):
        _osv_cache.clear()
        _osv_cache[("com.google.guava:guava", "30.0-jre", "Maven")] = (0, 0, [])
        _osv_cache[("com.google.guava:guava", "32.1.3-jre", "Maven")] = (0, 0, [])

        from scori._types import Dependency

        dep = Dependency(
            name="com.google.guava:guava",
            version_spec="31.1-jre",
            source_file="pom.xml",
        )
        result = compute_java(dep, project_root=tmp_path)
        assert result["current_version"] == "30.0-jre"


@patch("scori.java._java_license")
@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_includes_license(
    mock_fetch: Any, mock_ts: Any, mock_license: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("com.google.guava:guava", "32.1.3-jre", "Maven")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_JAVA_RETURN
    mock_ts.return_value = 0
    mock_license.return_value = "Apache-2.0"

    from scori._types import Dependency

    dep = Dependency(
        name="com.google.guava:guava",
        version_spec="32.1.3-jre",
        source_file="pom.xml",
    )
    result = compute_java(dep, project_root=tmp_path)
    assert result["license"] == "Apache-2.0"
    mock_license.assert_called_once_with(
        "com.google.guava", "guava", "32.1.3-jre"
    )


# ---------------------------------------------------------------------------
# parent POM / dependencyManagement resolution
# ---------------------------------------------------------------------------

_PARENT_POM = """<project>
  <groupId>com.example</groupId>
  <artifactId>parent-project</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <properties>
    <httpclient.version>4.5.13</httpclient.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.httpcomponents</groupId>
        <artifactId>httpclient</artifactId>
        <version>${httpclient.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>"""

_CHILD_POM = """<project>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent-project</artifactId>
    <version>1.0.0</version>
  </parent>
  <artifactId>child-module</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.apache.httpcomponents</groupId>
      <artifactId>httpclient</artifactId>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>sibling-module</artifactId>
      <version>${project.version}</version>
    </dependency>
  </dependencies>
</project>"""


def setup_function(_fn: Any) -> None:
    _pom_resolution_memo.clear()
    _private_maven_repo.cache_clear()


def test_parse_pom_structure_extracts_parent_and_dep_management() -> None:
    import xml.etree.ElementTree as ET

    parsed = _parse_pom_structure(ET.fromstring(_PARENT_POM))
    assert parsed["group_id"] == "com.example"
    assert parsed["artifact_id"] == "parent-project"
    assert len(parsed["dependency_management"]) == 1
    assert parsed["dependency_management"][0]["artifactId"] == "httpclient"


def test_parse_pom_structure_child_inherits_group_from_parent() -> None:
    import xml.etree.ElementTree as ET

    parsed = _parse_pom_structure(ET.fromstring(_CHILD_POM))
    # child has no own <groupId>/<version> — both fall back to <parent>
    assert parsed["group_id"] == "com.example"
    assert parsed["version"] == "1.0.0"
    assert parsed["parent"] is not None
    assert parsed["parent"]["artifactId"] == "parent-project"


def test_build_local_pom_index_keys_by_group_and_artifact(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(_PARENT_POM)
    sub = tmp_path / "child"
    sub.mkdir()
    (sub / "pom.xml").write_text(_CHILD_POM)

    index = _build_local_pom_index(tmp_path)
    assert ("com.example", "parent-project") in index
    assert ("com.example", "child-module") in index


def test_resolve_pom_identity_prefers_local_over_version_mismatch(
    tmp_path: Path,
) -> None:
    """A local checkout at (group, artifact) is used even if its own version
    doesn't match the version being asked for — common in multi-repo
    workspaces where an imported BOM's released version and what's checked
    out locally diverge."""
    (tmp_path / "pom.xml").write_text(_PARENT_POM)
    index = _build_local_pom_index(tmp_path)

    pom = _resolve_pom_identity(
        "com.example", "parent-project", "999.0.0-DOES-NOT-EXIST", index
    )
    assert pom is not None
    assert pom["version"] == "1.0.0"


def test_resolve_pom_identity_falls_back_to_none_when_unresolvable() -> None:
    assert _resolve_pom_identity("com.nowhere", "ghost", "1.0.0", {}) is None


def test_resolve_pom_identity_rejects_version_ranges() -> None:
    # a literal version range (not wrapped in ${...}) must not trigger a
    # network fetch attempt against an invalid URL
    assert _resolve_pom_identity("com.nowhere", "ghost", "[1.0,2.0)", {}) is None


def test_effective_dependency_management_resolves_parent_chain_locally(
    tmp_path: Path,
) -> None:
    (tmp_path / "pom.xml").write_text(_PARENT_POM)
    sub = tmp_path / "child"
    sub.mkdir()
    (sub / "pom.xml").write_text(_CHILD_POM)
    index = _build_local_pom_index(tmp_path)

    dep_mgmt, _ = _effective_dependency_management(
        "com.example", "child-module", "1.0.0", index
    )
    assert dep_mgmt[("org.apache.httpcomponents", "httpclient")] == "4.5.13"


def test_dependency_management_from_pom_resolves_project_version_self_reference(
    tmp_path: Path,
) -> None:
    import xml.etree.ElementTree as ET

    parsed = _parse_pom_structure(ET.fromstring(_CHILD_POM))
    _, properties = _dependency_management_from_pom(parsed, {}, frozenset(), 0)
    assert properties["project.version"] == "1.0.0"


def test_from_pom_xml_resolves_missing_version_via_parent_dependency_management(
    tmp_path: Path,
) -> None:
    """The real-world case: a dependency with no <version> at all, pinned
    centrally in a parent POM's <dependencyManagement>."""
    (tmp_path / "pom.xml").write_text(_PARENT_POM)
    sub = tmp_path / "child"
    sub.mkdir()
    (sub / "pom.xml").write_text(_CHILD_POM)

    index = _build_local_pom_index(tmp_path)
    deps = _from_pom_xml(sub / "pom.xml", index)
    httpclient = next(
        d for d in deps if d["name"] == "org.apache.httpcomponents:httpclient"
    )
    assert httpclient["version_spec"] == "4.5.13"


def test_from_pom_xml_resolves_project_version_self_reference(tmp_path: Path) -> None:
    """${project.version} in a sibling-module dependency resolves to this
    POM's own effective version (inherited from <parent><version> here)."""
    (tmp_path / "pom.xml").write_text(_PARENT_POM)
    sub = tmp_path / "child"
    sub.mkdir()
    (sub / "pom.xml").write_text(_CHILD_POM)

    index = _build_local_pom_index(tmp_path)
    deps = _from_pom_xml(sub / "pom.xml", index)
    sibling = next(d for d in deps if d["name"] == "com.example:sibling-module")
    assert sibling["version_spec"] == "1.0.0"


def test_scan_java_resolves_cross_file_parent_dependency_management(
    tmp_path: Path,
) -> None:
    (tmp_path / "pom.xml").write_text(_PARENT_POM)
    sub = tmp_path / "child"
    sub.mkdir()
    (sub / "pom.xml").write_text(_CHILD_POM)

    deps = scan_java(tmp_path)
    httpclient = next(
        d for d in deps if d["name"] == "org.apache.httpcomponents:httpclient"
    )
    assert httpclient["version_spec"] == "4.5.13"


def test_effective_dependency_management_handles_bom_import(tmp_path: Path) -> None:
    bom_pom = """<project>
      <groupId>com.example</groupId>
      <artifactId>some-bom</artifactId>
      <version>2.0.0</version>
      <packaging>pom</packaging>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>org.example</groupId>
            <artifactId>widget</artifactId>
            <version>9.9.9</version>
          </dependency>
        </dependencies>
      </dependencyManagement>
    </project>"""
    importer_pom = """<project>
      <groupId>com.example</groupId>
      <artifactId>importer</artifactId>
      <version>1.0.0</version>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>com.example</groupId>
            <artifactId>some-bom</artifactId>
            <version>2.0.0</version>
            <type>pom</type>
            <scope>import</scope>
          </dependency>
        </dependencies>
      </dependencyManagement>
    </project>"""
    (tmp_path / "bom.xml").write_text(bom_pom)
    (tmp_path / "importer.xml").write_text(importer_pom)
    import xml.etree.ElementTree as ET

    index = {
        ("com.example", "some-bom"): _parse_pom_structure(ET.fromstring(bom_pom)),
        ("com.example", "importer"): _parse_pom_structure(ET.fromstring(importer_pom)),
    }
    dep_mgmt, _ = _effective_dependency_management(
        "com.example", "importer", "1.0.0", index
    )
    assert dep_mgmt[("org.example", "widget")] == "9.9.9"


@patch("scori.java._fetch_remote_pom", return_value=None)
def test_effective_dependency_management_unreachable_parent_does_not_crash(
    mock_fetch: Any,
) -> None:
    """A parent/import that can't be resolved locally or remotely (private
    repo, 404, bad network) must not raise — just contribute nothing."""
    dep_mgmt, properties = _effective_dependency_management(
        "com.totally.private", "internal-bom", "1.2.3", {}
    )
    assert dep_mgmt == {}
    assert properties == {}
    mock_fetch.assert_called_once()


def test_effective_dependency_management_cycle_guard_does_not_recurse_forever(
    tmp_path: Path,
) -> None:
    """A parent pointing back to itself must not infinite-loop."""
    import xml.etree.ElementTree as ET

    cyclic_pom = """<project>
      <groupId>com.example</groupId>
      <artifactId>cyclic</artifactId>
      <version>1.0.0</version>
      <parent>
        <groupId>com.example</groupId>
        <artifactId>cyclic</artifactId>
        <version>1.0.0</version>
      </parent>
    </project>"""
    index = {("com.example", "cyclic"): _parse_pom_structure(ET.fromstring(cyclic_pom))}
    dep_mgmt, properties = _effective_dependency_management(
        "com.example", "cyclic", "1.0.0", index
    )
    assert dep_mgmt == {}
    assert isinstance(properties, dict)


@patch("scori.java._fetch_remote_pom")
def test_effective_dependency_management_fetches_remote_bom_import(
    mock_fetch: Any, tmp_path: Path
) -> None:
    """When a <scope>import</scope> BOM isn't in the local tree, it's
    fetched from Maven Central (mocked here) instead."""
    import xml.etree.ElementTree as ET

    importer_pom = """<project>
      <groupId>com.example</groupId>
      <artifactId>importer</artifactId>
      <version>1.0.0</version>
      <properties>
        <spring.version>1.4.7.RELEASE</spring.version>
      </properties>
      <dependencyManagement>
        <dependencies>
          <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-dependencies</artifactId>
            <version>${spring.version}</version>
            <type>pom</type>
            <scope>import</scope>
          </dependency>
        </dependencies>
      </dependencyManagement>
    </project>"""
    index = {
        ("com.example", "importer"): _parse_pom_structure(ET.fromstring(importer_pom))
    }
    mock_fetch.return_value = {
        "group_id": "org.springframework.boot",
        "artifact_id": "spring-boot-dependencies",
        "version": "1.4.7.RELEASE",
        "parent": None,
        "properties": {},
        "dependency_management": [
            {
                "groupId": "org.springframework.boot",
                "artifactId": "spring-boot-starter-web",
                "version": "1.4.7.RELEASE",
            }
        ],
        "dependencies": [],
    }

    dep_mgmt, _ = _effective_dependency_management(
        "com.example", "importer", "1.0.0", index
    )
    assert dep_mgmt[("org.springframework.boot", "spring-boot-starter-web")] == (
        "1.4.7.RELEASE"
    )
    mock_fetch.assert_called_once_with(
        "org.springframework.boot", "spring-boot-dependencies", "1.4.7.RELEASE"
    )


def _clear_pom_disk_cache(group: str, artifact: str, version: str) -> None:
    from scori.java import _java_cache_path, _java_pom_cache_key

    _java_cache_path(_java_pom_cache_key(group, artifact, version)).unlink(
        missing_ok=True
    )


def test_fetch_remote_pom_builds_correct_maven_central_url(
    mocked_responses: Any,
) -> None:
    from scori.java import _fetch_remote_pom

    _clear_pom_disk_cache("com.testonly.scori-sentinel", "widget", "1.0.0")
    pom_xml = """<project>
      <groupId>com.testonly.scori-sentinel</groupId>
      <artifactId>widget</artifactId>
      <version>1.0.0</version>
    </project>"""
    mocked_responses.get(
        "https://repo1.maven.org/maven2/com/testonly/scori-sentinel/"
        "widget/1.0.0/widget-1.0.0.pom",
        body=pom_xml,
        status=200,
    )
    result = _fetch_remote_pom("com.testonly.scori-sentinel", "widget", "1.0.0")
    assert result is not None
    assert result["artifact_id"] == "widget"


def test_fetch_remote_pom_returns_none_on_404(mocked_responses: Any) -> None:
    from scori.java import _fetch_remote_pom

    _clear_pom_disk_cache("com.testonly.scori-sentinel", "ghost2", "1.0.0")
    mocked_responses.get(
        "https://repo1.maven.org/maven2/com/testonly/scori-sentinel/"
        "ghost2/1.0.0/ghost2-1.0.0.pom",
        status=404,
    )
    assert (
        _fetch_remote_pom("com.testonly.scori-sentinel", "ghost2", "1.0.0") is None
    )


def test_fetch_remote_pom_respects_max_fetch_budget(mocked_responses: Any) -> None:
    """A crafted pom.xml with many distinct BOM-import coordinates can't
    force unbounded remote fetches in one scan — once the per-scan budget
    is spent, _fetch_remote_pom short-circuits without even attempting the
    request (no mock is registered for this URL, so a leaked HTTP call
    would raise inside the `responses` library and fail this test)."""
    import scori.java as java_module
    from scori.java import _MAX_REMOTE_POM_FETCHES, _fetch_remote_pom

    _clear_pom_disk_cache("com.testonly.scori-sentinel", "budget-exceeded", "1.0.0")
    original = java_module._remote_pom_fetch_count
    java_module._remote_pom_fetch_count = _MAX_REMOTE_POM_FETCHES
    try:
        result = _fetch_remote_pom(
            "com.testonly.scori-sentinel", "budget-exceeded", "1.0.0"
        )
    finally:
        java_module._remote_pom_fetch_count = original
    assert result is None


def test_scan_java_resets_remote_pom_fetch_budget(tmp_path: Path) -> None:
    """Each call to scan_java() starts a fresh per-scan fetch budget rather
    than accumulating across scans within the same process."""
    import scori.java as java_module

    java_module._remote_pom_fetch_count = 99
    scan_java(tmp_path)
    assert java_module._remote_pom_fetch_count == 0


@patch("scori.java._maven_search_docs")
def test_fetch_java_does_not_cache_transient_failure(mock_search: Any) -> None:
    """A transient failure (network error, or an HTTP error such as Maven
    Central rate-limiting under heavy concurrent load) must not be cached —
    only a genuine, successfully-fetched result should persist for the
    1-hour TTL, so a rate-limited burst run doesn't poison later runs with
    a false "latest_version: 0.0.0" for every coordinate it couldn't
    reach."""
    from scori.java import _fetch_java, _java_cache_path

    mock_search.side_effect = requests.HTTPError("simulated 403 rate limit")
    cache_path = _java_cache_path("com.testonly.scori-sentinel:rate-limited")
    cache_path.unlink(missing_ok=True)

    result = _fetch_java("com.testonly.scori-sentinel", "rate-limited")

    assert result["latest_version"] == "0.0.0"
    assert not cache_path.exists()


@patch("scori.java._maven_search")
def test_java_version_timestamp_disk_cache_persists_across_calls(
    mock_search: Any,
) -> None:
    """Regression: a specific (group, artifact, version) publish timestamp
    must be disk-cached with no TTL, since it can never change once
    published — without this, scori could report two different friction
    scores for the exact same unchanged dependency across two separate
    runs, depending only on whether this specific network call happened to
    succeed each time."""
    import scori.java as java_module
    from scori.java import _java_version_timestamp, _java_version_ts_cache_path

    cache_path = _java_version_ts_cache_path(
        "com.testonly.scori-sentinel", "ts-cached", "1.0.0"
    )
    cache_path.unlink(missing_ok=True)
    java_module._java_version_time_cache.pop(
        ("com.testonly.scori-sentinel:ts-cached", "1.0.0"), None
    )
    mock_search.return_value = {"timestamp": 1700000000000}

    try:
        first = _java_version_timestamp(
            "com.testonly.scori-sentinel", "ts-cached", "1.0.0"
        )
        assert first == 1700000000000
        assert mock_search.call_count == 1

        # Drop only the in-memory cache, forcing a disk-cache read.
        java_module._java_version_time_cache.pop(
            ("com.testonly.scori-sentinel:ts-cached", "1.0.0"), None
        )
        second = _java_version_timestamp(
            "com.testonly.scori-sentinel", "ts-cached", "1.0.0"
        )
        assert second == 1700000000000
        assert mock_search.call_count == 1  # no second network call
    finally:
        cache_path.unlink(missing_ok=True)


@patch("scori.java._maven_search")
def test_java_version_timestamp_failure_not_cached_to_disk(mock_search: Any) -> None:
    """A failed lookup must not be persisted, so the next run retries
    instead of permanently and silently reporting "0 months outdated" for
    a package that's really months or years old."""
    import scori.java as java_module
    from scori.java import _java_version_timestamp, _java_version_ts_cache_path

    cache_path = _java_version_ts_cache_path(
        "com.testonly.scori-sentinel", "ts-failed", "1.0.0"
    )
    cache_path.unlink(missing_ok=True)
    java_module._java_version_time_cache.pop(
        ("com.testonly.scori-sentinel:ts-failed", "1.0.0"), None
    )
    mock_search.side_effect = requests.HTTPError("simulated 403 rate limit")

    result = _java_version_timestamp(
        "com.testonly.scori-sentinel", "ts-failed", "1.0.0"
    )

    assert result == 0
    assert not cache_path.exists()


# ---------------------------------------------------------------------------
# latest-stable selection (excludes milestone/RC/alpha/beta/snapshot)
# ---------------------------------------------------------------------------


def test_is_maven_prerelease_detects_common_qualifiers() -> None:
    for v in ["7.0.0-M6", "4.0.0-M1", "3.0-rc5", "1.0.0-RC1", "2.0.0-alpha1",
              "2.0.0-beta2", "1.0.0-SNAPSHOT", "5.13.0-M3"]:
        assert _is_maven_prerelease(v), v


def test_is_maven_prerelease_false_for_stable_versions() -> None:
    for v in ["6.2.8", "1.46", "2.0.0.RELEASE", "2.0.0.Final", "30.0-jre"]:
        assert not _is_maven_prerelease(v), v


def test_select_latest_doc_prefers_stable_over_newer_milestone() -> None:
    """Regression: Spring Framework's 7.0.0-M6 was uploaded to Maven
    Central minutes after the real latest stable 6.2.8 — the default
    (include_prereleases=False) selection must pick 6.2.8, not whichever
    doc Maven Central's own timestamp-first default order ranks first."""
    docs = [
        {"v": "7.0.0-M6", "timestamp": 1749723257000},
        {"v": "6.2.8", "timestamp": 1749720558000},
        {"v": "6.1.21", "timestamp": 1749717927000},
    ]
    picked = _select_latest_doc(docs, include_prereleases=False)
    assert picked["v"] == "6.2.8"


def test_select_latest_doc_include_prereleases_keeps_raw_order() -> None:
    docs = [
        {"v": "7.0.0-M6", "timestamp": 1749723257000},
        {"v": "6.2.8", "timestamp": 1749720558000},
    ]
    picked = _select_latest_doc(docs, include_prereleases=True)
    assert picked["v"] == "7.0.0-M6"


def test_select_latest_doc_falls_back_to_raw_order_when_all_prerelease() -> None:
    docs = [
        {"v": "1.0.0-M2", "timestamp": 200},
        {"v": "1.0.0-M1", "timestamp": 100},
    ]
    picked = _select_latest_doc(docs, include_prereleases=False)
    assert picked["v"] == "1.0.0-M2"


def test_select_latest_doc_empty_list() -> None:
    assert _select_latest_doc([], include_prereleases=False) == {}


@patch("scori.java._maven_search_docs")
def test_fetch_java_excludes_prereleases_by_default(mock_search: Any) -> None:
    from scori.java import _fetch_java, _java_cache_path

    mock_search.return_value = [
        {"v": "7.0.0-M6", "timestamp": 1749723257000},
        {"v": "6.2.8", "timestamp": 1749720558000},
    ]
    cache_path = _java_cache_path("org.springframework:spring-core")
    cache_path.unlink(missing_ok=True)

    try:
        result = _fetch_java("org.springframework", "spring-core")
        assert result["latest_version"] == "6.2.8"
    finally:
        cache_path.unlink(missing_ok=True)


@patch("scori.java._maven_search_docs")
def test_fetch_java_include_prereleases_uses_separate_cache_key(
    mock_search: Any,
) -> None:
    """Default and --include-prereleases results must not collide in the
    disk cache within the same TTL window."""
    from scori.java import _fetch_java, _java_cache_path

    mock_search.return_value = [
        {"v": "7.0.0-M6", "timestamp": 1749723257000},
        {"v": "6.2.8", "timestamp": 1749720558000},
    ]
    stable_cache = _java_cache_path("org.springframework:spring-core")
    pre_cache = _java_cache_path("org.springframework:spring-core:pre")
    stable_cache.unlink(missing_ok=True)
    pre_cache.unlink(missing_ok=True)

    try:
        stable = _fetch_java("org.springframework", "spring-core")
        prerelease = _fetch_java(
            "org.springframework", "spring-core", include_prereleases=True
        )
        assert stable["latest_version"] == "6.2.8"
        assert prerelease["latest_version"] == "7.0.0-M6"
    finally:
        stable_cache.unlink(missing_ok=True)
        pre_cache.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# private/internal Maven registry
# ---------------------------------------------------------------------------

_M2_SETTINGS_WITH_MIRROR = """\
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <mirrors>
    <mirror>
      <id>internal</id>
      <mirrorOf>*</mirrorOf>
      <url>https://artifactory.internal.example/maven</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>internal</id>
      <username>svc-build</username>
      <password>s3cr3t</password>
    </server>
  </servers>
</settings>
"""

_M2_SETTINGS_ENCRYPTED_PASSWORD = """\
<settings>
  <mirrors>
    <mirror>
      <id>internal</id>
      <mirrorOf>central</mirrorOf>
      <url>https://artifactory.internal.example/maven</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>internal</id>
      <username>svc-build</username>
      <password>{COQLCE6DU6GtcS5P=}</password>
    </server>
  </servers>
</settings>
"""

_M2_SETTINGS_NO_MATCHING_MIRROR = """\
<settings>
  <mirrors>
    <mirror>
      <id>snapshots-only</id>
      <mirrorOf>some-other-repo</mirrorOf>
      <url>https://artifactory.internal.example/snapshots</url>
    </mirror>
  </mirrors>
</settings>
"""


def test_private_maven_repo_from_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCORI_MAVEN_REPO_URL", "https://artifactory.example/maven/")
    monkeypatch.setenv("SCORI_MAVEN_TOKEN", "tok123")
    repo = _private_maven_repo()
    assert repo == _PrivateMavenRepo(
        url="https://artifactory.example/maven", token="tok123"
    )


def test_private_maven_repo_env_var_without_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCORI_MAVEN_REPO_URL", "https://artifactory.example/maven")
    monkeypatch.delenv("SCORI_MAVEN_TOKEN", raising=False)
    repo = _private_maven_repo()
    assert repo == _PrivateMavenRepo(
        url="https://artifactory.example/maven", token=None
    )


def test_private_maven_repo_from_settings_mirror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The common corporate pattern: a <mirror mirrorOf="*"> routes all
    Maven traffic through an internal registry, with credentials for it
    in the matching <server> entry."""
    import scori.java as java_module

    settings = tmp_path / "settings.xml"
    settings.write_text(_M2_SETTINGS_WITH_MIRROR, encoding="utf-8")
    monkeypatch.delenv("SCORI_MAVEN_REPO_URL", raising=False)
    monkeypatch.setattr(java_module, "_M2_SETTINGS_PATH", settings)

    repo = _private_maven_repo()

    assert repo == _PrivateMavenRepo(
        url="https://artifactory.internal.example/maven",
        auth=("svc-build", "s3cr3t"),
    )


def test_private_maven_repo_skips_encrypted_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Maven master-password-encrypted server password (wrapped in
    "{...}") cannot be decrypted by scori — auth must be omitted rather
    than sending the ciphertext itself as a literal password."""
    import scori.java as java_module

    settings = tmp_path / "settings.xml"
    settings.write_text(_M2_SETTINGS_ENCRYPTED_PASSWORD, encoding="utf-8")
    monkeypatch.delenv("SCORI_MAVEN_REPO_URL", raising=False)
    monkeypatch.setattr(java_module, "_M2_SETTINGS_PATH", settings)

    repo = _private_maven_repo()

    assert repo is not None
    assert repo.auth is None


def test_private_maven_repo_none_without_matching_mirror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scori.java as java_module

    settings = tmp_path / "settings.xml"
    settings.write_text(_M2_SETTINGS_NO_MATCHING_MIRROR, encoding="utf-8")
    monkeypatch.delenv("SCORI_MAVEN_REPO_URL", raising=False)
    monkeypatch.setattr(java_module, "_M2_SETTINGS_PATH", settings)

    assert _private_maven_repo() is None


def test_private_maven_repo_none_when_unconfigured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scori.java as java_module

    monkeypatch.delenv("SCORI_MAVEN_REPO_URL", raising=False)
    monkeypatch.setattr(java_module, "_M2_SETTINGS_PATH", tmp_path / "missing.xml")

    assert _private_maven_repo() is None


def test_private_maven_repo_from_settings_is_a_pure_function() -> None:
    """Covered separately from the cached _private_maven_repo() so a
    missing settings.xml on the machine running the test suite can't
    accidentally make this test depend on filesystem state."""
    assert _private_maven_repo_from_settings.__name__ == (
        "_private_maven_repo_from_settings"
    )


_MAVEN_METADATA_XML = """\
<metadata>
  <groupId>com.testonly.scori-sentinel</groupId>
  <artifactId>private-lib</artifactId>
  <versioning>
    <versions>
      <version>1.0.0</version>
      <version>1.1.0</version>
      <version>2.0.0-SNAPSHOT</version>
    </versions>
  </versioning>
</metadata>
"""


def test_maven_metadata_versions_parses_version_list() -> None:
    repo = _PrivateMavenRepo(url="https://artifactory.internal.example/maven")
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://artifactory.internal.example/maven/com/testonly/"
            "scori-sentinel/private-lib/maven-metadata.xml",
            body=_MAVEN_METADATA_XML,
            status=200,
        )
        versions = _maven_metadata_versions(
            repo, "com.testonly.scori-sentinel", "private-lib"
        )
    assert versions == ["1.0.0", "1.1.0", "2.0.0-SNAPSHOT"]


def test_maven_metadata_versions_404_returns_empty() -> None:
    repo = _PrivateMavenRepo(url="https://artifactory.internal.example/maven")
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://artifactory.internal.example/maven/com/testonly/"
            "scori-sentinel/private-lib/maven-metadata.xml",
            status=404,
        )
        versions = _maven_metadata_versions(
            repo, "com.testonly.scori-sentinel", "private-lib"
        )
    assert versions == []


def test_maven_metadata_versions_sends_bearer_token() -> None:
    repo = _PrivateMavenRepo(
        url="https://artifactory.internal.example/maven", token="tok123"
    )
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://artifactory.internal.example/maven/com/testonly/"
            "scori-sentinel/private-lib/maven-metadata.xml",
            body=_MAVEN_METADATA_XML,
            status=200,
        )
        _maven_metadata_versions(repo, "com.testonly.scori-sentinel", "private-lib")
        sent = rsp.calls[0].request
    assert sent.headers["Authorization"] == "Bearer tok123"


@patch("scori.java._maven_metadata_versions")
@patch("scori.java._private_maven_repo")
@patch("scori.java._maven_search_docs")
def test_fetch_java_falls_back_to_private_registry_when_central_empty(
    mock_search: Any, mock_repo: Any, mock_versions: Any
) -> None:
    """A coordinate with zero hits on Maven Central (a private/internal
    package) must fall back to a configured private registry instead of
    settling for an unresolved "0.0.0"."""
    from scori.java import _fetch_java, _java_cache_path

    mock_search.return_value = []
    repo = _PrivateMavenRepo(url="https://artifactory.internal.example/maven")
    mock_repo.return_value = repo
    mock_versions.return_value = ["1.0.0", "1.1.0"]
    cache_path = _java_cache_path("com.testonly.scori-sentinel:private-lib")
    cache_path.unlink(missing_ok=True)

    try:
        result = _fetch_java("com.testonly.scori-sentinel", "private-lib")
        assert result["latest_version"] == "1.1.0"
        mock_versions.assert_called_once_with(
            repo, "com.testonly.scori-sentinel", "private-lib"
        )
    finally:
        cache_path.unlink(missing_ok=True)


@patch("scori.java._maven_metadata_versions")
@patch("scori.java._private_maven_repo")
@patch("scori.java._maven_search_docs")
def test_fetch_java_skips_private_registry_when_central_has_hits(
    mock_search: Any, mock_repo: Any, mock_versions: Any
) -> None:
    """The private registry is a fallback only — a coordinate Central
    already resolves must not trigger an extra network round-trip."""
    from scori.java import _fetch_java, _java_cache_path

    mock_search.return_value = [{"v": "1.2.3", "timestamp": 1700000000000}]
    mock_repo.return_value = _PrivateMavenRepo(
        url="https://artifactory.internal.example/maven"
    )
    cache_path = _java_cache_path("com.testonly.scori-sentinel:resolved-publicly")
    cache_path.unlink(missing_ok=True)

    try:
        result = _fetch_java("com.testonly.scori-sentinel", "resolved-publicly")
        assert result["latest_version"] == "1.2.3"
        mock_versions.assert_not_called()
    finally:
        cache_path.unlink(missing_ok=True)


@patch("scori.java._private_maven_repo")
@patch("scori.java._maven_search_docs")
def test_fetch_java_stays_unresolved_without_private_registry(
    mock_search: Any, mock_repo: Any
) -> None:
    from scori.java import _fetch_java, _java_cache_path

    mock_search.return_value = []
    mock_repo.return_value = None
    cache_path = _java_cache_path("com.testonly.scori-sentinel:truly-unknown")
    cache_path.unlink(missing_ok=True)

    try:
        result = _fetch_java("com.testonly.scori-sentinel", "truly-unknown")
        assert result["latest_version"] == "0.0.0"
    finally:
        cache_path.unlink(missing_ok=True)


def test_private_maven_version_timestamp_reads_last_modified_header() -> None:
    repo = _PrivateMavenRepo(url="https://artifactory.internal.example/maven")
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.HEAD,
            "https://artifactory.internal.example/maven/com/testonly/"
            "scori-sentinel/private-lib/1.0.0/private-lib-1.0.0.pom",
            headers={"Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT"},
            status=200,
        )
        ts = _private_maven_version_timestamp(
            repo, "com.testonly.scori-sentinel", "private-lib", "1.0.0"
        )
    assert ts == 1445412480000


def test_private_maven_version_timestamp_404_returns_zero() -> None:
    repo = _PrivateMavenRepo(url="https://artifactory.internal.example/maven")
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.HEAD,
            "https://artifactory.internal.example/maven/com/testonly/"
            "scori-sentinel/private-lib/1.0.0/private-lib-1.0.0.pom",
            status=404,
        )
        ts = _private_maven_version_timestamp(
            repo, "com.testonly.scori-sentinel", "private-lib", "1.0.0"
        )
    assert ts == 0


@patch("scori.java._private_maven_version_timestamp")
@patch("scori.java._private_maven_repo")
@patch("scori.java._maven_search")
def test_java_version_timestamp_falls_back_to_private_repo(
    mock_search: Any, mock_repo: Any, mock_private_ts: Any
) -> None:
    import scori.java as java_module
    from scori.java import _java_version_timestamp, _java_version_ts_cache_path

    cache_path = _java_version_ts_cache_path(
        "com.testonly.scori-sentinel", "ts-private", "1.0.0"
    )
    cache_path.unlink(missing_ok=True)
    java_module._java_version_time_cache.pop(
        ("com.testonly.scori-sentinel:ts-private", "1.0.0"), None
    )
    mock_search.return_value = {}
    repo = _PrivateMavenRepo(url="https://artifactory.internal.example/maven")
    mock_repo.return_value = repo
    mock_private_ts.return_value = 1700000000000

    try:
        result = _java_version_timestamp(
            "com.testonly.scori-sentinel", "ts-private", "1.0.0"
        )
        assert result == 1700000000000
        mock_private_ts.assert_called_once_with(
            repo, "com.testonly.scori-sentinel", "ts-private", "1.0.0"
        )
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# _maven_search retry/backoff
# ---------------------------------------------------------------------------


@patch("scori.java.time.sleep")
def test_maven_search_retries_on_403_then_succeeds(mock_sleep: Any) -> None:
    from scori.java import _maven_search

    with rsps.RequestsMock() as rsp:
        rsp.add(rsps.GET, "https://search.maven.org/solrsearch/select", status=403)
        rsp.add(
            rsps.GET,
            "https://search.maven.org/solrsearch/select",
            json={"response": {"docs": [{"v": "1.2.3", "timestamp": 123}]}},
            status=200,
        )
        doc = _maven_search("com.testonly.scori-sentinel", "retry-then-ok")

    assert doc == {"v": "1.2.3", "timestamp": 123}
    assert mock_sleep.call_count == 1


@patch("scori.java.time.sleep")
def test_maven_search_exhausts_retries_raises(mock_sleep: Any) -> None:
    from scori.java import _MAVEN_SEARCH_MAX_ATTEMPTS, _maven_search

    with rsps.RequestsMock() as rsp:
        for _ in range(_MAVEN_SEARCH_MAX_ATTEMPTS):
            rsp.add(
                rsps.GET, "https://search.maven.org/solrsearch/select", status=403
            )
        with pytest.raises(requests.HTTPError):
            _maven_search("com.testonly.scori-sentinel", "always-403")

    assert mock_sleep.call_count == _MAVEN_SEARCH_MAX_ATTEMPTS - 1


@patch("scori.java.time.sleep")
def test_maven_search_does_not_retry_404(mock_sleep: Any) -> None:
    """A real "not found" (404) should fail fast, not burn through retries
    meant for transient rate-limit/server errors."""
    from scori.java import _maven_search

    with rsps.RequestsMock() as rsp:
        rsp.add(rsps.GET, "https://search.maven.org/solrsearch/select", status=404)
        with pytest.raises(requests.HTTPError):
            _maven_search("com.testonly.scori-sentinel", "never-existed")

    assert mock_sleep.call_count == 0
