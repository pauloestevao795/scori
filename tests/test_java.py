"""Tests for the Java (Maven + Gradle) ecosystem adapter."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.friction import _osv_cache
from scori.java import (
    _from_build_gradle,
    _from_gradle_lockfile,
    _from_pom_xml,
    _numeric_core,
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


@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_classifies_jump_despite_qualifier(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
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

    from scori._types import Dependency

    dep = Dependency(
        name="com.google.guava:guava",
        version_spec="30.0-jre",
        source_file="pom.xml",
    )
    result = compute_java(dep, project_root=tmp_path)
    assert result["version_jump"] == "major"
    assert result["score"] >= 50


@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_basic(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("com.google.guava:guava", "31.1-jre", "Maven")] = (0, 0, [])
    _osv_cache[("com.google.guava:guava", "32.1.3-jre", "Maven")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_JAVA_RETURN
    mock_ts.return_value = 0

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
    assert result["alternatives"] == []


@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_up_to_date(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("junit:junit", "4.13.2", "Maven")] = (0, 0, [])
    mock_fetch.return_value = {
        "coordinate": "junit:junit",
        "latest_version": "4.13.2",
        "latest_timestamp": 0,
    }
    mock_ts.return_value = 0

    from scori._types import Dependency

    dep = Dependency(name="junit:junit", version_spec="4.13.2", source_file="pom.xml")
    result = compute_java(dep, project_root=tmp_path)
    assert result["current_version"] == result["latest_version"] == "4.13.2"
    assert result["score"] == 0


@patch("scori.java._java_version_timestamp")
@patch("scori.java._fetch_java")
def test_compute_java_with_cves(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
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
def test_compute_java_transitive_pts(
    mock_fetch: Any, mock_ts: Any, tmp_path: Path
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
