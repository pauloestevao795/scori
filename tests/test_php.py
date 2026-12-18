"""Tests for the PHP (Packagist/Composer) ecosystem adapter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from scori.php import (
    _fetch_fophp_advisories,
    _fophp_matches_version,
    _from_composer_json,
    _from_composer_lock,
    _parse_composer_lock,
    _php_vuln_counts,
    compute_php,
    load_transitive_counts_php,
    scan_php,
)

_COMPOSER_LOCK = json.dumps({
    "packages": [
        {
            "name": "monolog/monolog",
            "version": "2.9.1",
            "require": {"php": ">=7.2", "psr/log": "^1.0.1 || ^2.0 || ^3.0"},
        },
        {
            "name": "psr/log",
            "version": "3.0.0",
            "require": {"php": ">=8.0.0"},
        },
        {
            "name": "symfony/console",
            "version": "6.3.0",
            "require": {"php": ">=8.1", "psr/log": "^1|^2|^3"},
        },
    ],
    "packages-dev": [
        {
            "name": "phpunit/phpunit",
            "version": "10.1.0",
            "require": {"php": ">=8.1"},
        }
    ],
})


# ---------------------------------------------------------------------------
# _from_composer_json
# ---------------------------------------------------------------------------


def test_from_composer_json_basic(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text(json.dumps({
        "require": {"php": ">=8.0", "monolog/monolog": "^2.0"},
        "require-dev": {"phpunit/phpunit": "^10.0"},
    }))
    deps = _from_composer_json(tmp_path / "composer.json")
    names = {d["name"] for d in deps}
    assert names == {"monolog/monolog", "phpunit/phpunit"}


def test_from_composer_json_version_spec(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text(json.dumps({
        "require": {"monolog/monolog": "^2.0"},
    }))
    deps = _from_composer_json(tmp_path / "composer.json")
    assert deps[0]["version_spec"] == "^2.0"
    assert deps[0]["source_file"] == "composer.json"


def test_from_composer_json_no_deps(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text(json.dumps({"require": {"php": ">=8.0"}}))
    assert _from_composer_json(tmp_path / "composer.json") == []


# ---------------------------------------------------------------------------
# _parse_composer_lock
# ---------------------------------------------------------------------------


def test_parse_composer_lock_versions() -> None:
    versions, _ = _parse_composer_lock(_COMPOSER_LOCK)
    assert versions["monolog/monolog"] == "2.9.1"
    assert versions["psr/log"] == "3.0.0"


def test_parse_composer_lock_reverse_deps() -> None:
    _, reverse = _parse_composer_lock(_COMPOSER_LOCK)
    # psr/log is required by monolog/monolog and symfony/console -> 2
    assert reverse["psr/log"] == 2
    assert "php" not in reverse


def test_parse_composer_lock_invalid_json() -> None:
    versions, reverse = _parse_composer_lock("{not json")
    assert versions == {}
    assert reverse == {}


# ---------------------------------------------------------------------------
# _from_composer_lock / load_transitive_counts_php
# ---------------------------------------------------------------------------


def test_from_composer_lock_lookup(tmp_path: Path) -> None:
    (tmp_path / "composer.lock").write_text(_COMPOSER_LOCK)
    assert _from_composer_lock("monolog/monolog", tmp_path) == "2.9.1"
    assert _from_composer_lock("nonexistent/pkg", tmp_path) == ""


def test_load_transitive_counts_php(tmp_path: Path) -> None:
    (tmp_path / "composer.lock").write_text(_COMPOSER_LOCK)
    counts = load_transitive_counts_php(tmp_path)
    assert counts["psr/log"] == 2


def test_load_transitive_counts_php_no_lockfile(tmp_path: Path) -> None:
    assert load_transitive_counts_php(tmp_path) == {}


# ---------------------------------------------------------------------------
# scan_php
# ---------------------------------------------------------------------------


def test_scan_php_basic(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text(json.dumps({
        "require": {"monolog/monolog": "^2.0"},
    }))
    deps = scan_php(tmp_path)
    assert deps[0]["name"] == "monolog/monolog"


def test_scan_php_skips_vendor(tmp_path: Path) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "composer.json").write_text(json.dumps({
        "require": {"should/skip": "1.0"}
    }))
    (tmp_path / "composer.json").write_text(json.dumps({
        "require": {"real/dep": "1.0"}
    }))
    deps = scan_php(tmp_path)
    names = {d["name"] for d in deps}
    assert "real/dep" in names
    assert "should/skip" not in names


def test_scan_php_empty_project(tmp_path: Path) -> None:
    assert scan_php(tmp_path) == []


# ---------------------------------------------------------------------------
# compute_php
# ---------------------------------------------------------------------------


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_basic(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []
    mock_fetch.return_value = {
        "package": "monolog/monolog",
        "latest_version": "2.9.1",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(
        name="monolog/monolog", version_spec="2.0.0", source_file="composer.json"
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["current_version"] == "2.0.0"
    assert result["latest_version"] == "2.9.1"
    assert result["version_jump"] == "minor"
    assert result["breaking_signals"] == []
    assert result["yanked"] is False


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_includes_license(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []
    mock_fetch.return_value = {
        "package": "monolog/monolog",
        "latest_version": "2.9.1",
        "published_by_version": {},
        "license_by_version": {"2.0.0": "MIT"},
    }

    from scori._types import Dependency

    dep = Dependency(
        name="monolog/monolog", version_spec="2.0.0", source_file="composer.json"
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["license"] == "MIT"


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_up_to_date(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []
    mock_fetch.return_value = {
        "package": "psr/log",
        "latest_version": "3.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(name="psr/log", version_spec="3.0.0", source_file="composer.json")
    result = compute_php(dep, project_root=tmp_path)
    assert result["score"] == 0


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_with_cves(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_fophp.return_value = []

    def osv_raw_side_effect(
        package: str, version: str, ecosystem: str = "Packagist"
    ) -> list[dict[str, Any]]:
        if version == "1.0.0":
            return [
                {"id": "CVE-TEST-1", "database_specific": {"severity": "CRITICAL"}},
                {
                    "id": "CVE-TEST-2",
                    "database_specific": {"cwe_ids": ["CWE-79"]},
                },
            ]
        return []

    mock_osv_raw.side_effect = osv_raw_side_effect
    mock_fetch.return_value = {
        "package": "vendor/vuln",
        "latest_version": "1.1.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(
        name="vendor/vuln", version_spec="1.0.0", source_file="composer.json"
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["cwe_ids"] == ["CWE-79"]


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_unresolved_version(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []
    mock_fetch.return_value = {
        "package": "vendor/foo",
        "latest_version": "1.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(name="vendor/foo", version_spec="*", source_file="composer.json")
    result = compute_php(dep, project_root=tmp_path)
    assert result["current_version"] == "0.0.0"
    assert result["cve_current"] == -1


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_prefers_lockfile_version(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    (tmp_path / "composer.lock").write_text(_COMPOSER_LOCK)
    mock_fetch.return_value = {
        "package": "monolog/monolog",
        "latest_version": "2.9.1",
        "published_by_version": {},
    }
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []

    from scori._types import Dependency

    dep = Dependency(
        name="monolog/monolog", version_spec="^2.0", source_file="composer.json"
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["current_version"] == "2.9.1"


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_transitive_pts(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []
    mock_fetch.return_value = {
        "package": "vendor/foo",
        "latest_version": "2.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(
        name="vendor/foo", version_spec="1.0.0", source_file="composer.json"
    )
    result = compute_php(dep, transitive_affected=3, project_root=tmp_path)
    assert result["score"] == 59
    assert result["transitive_affected"] == 3


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_abandoned_package_is_yanked(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = []
    mock_fetch.return_value = {
        "package": "swiftmailer/swiftmailer",
        "latest_version": "6.0.0",
        "published_by_version": {},
        "abandoned": True,
    }

    from scori._types import Dependency

    dep = Dependency(
        name="swiftmailer/swiftmailer",
        version_spec="6.0.0",
        source_file="composer.json",
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["yanked"] is True


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_fophp_advisory_adds_uncounted_cve(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    """A FriendsOfPHP advisory matching the current version is counted when
    OSV doesn't already report the same id, but not double-counted when it
    does."""
    mock_osv_raw.return_value = []
    mock_fophp.return_value = [
        {"id": "CVE-2024-FAKE", "ranges": [[">=1.0.0", "<1.5.0"]]},
    ]
    mock_fetch.return_value = {
        "package": "vendor/legacy",
        "latest_version": "1.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(
        name="vendor/legacy", version_spec="1.0.0", source_file="composer.json"
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["cve_current"] == 1


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
@patch("scori.php._fetch_php")
def test_compute_php_fophp_advisory_deduped_against_osv(
    mock_fetch: Any, mock_osv_raw: Any, mock_fophp: Any, tmp_path: Path
) -> None:
    mock_osv_raw.return_value = [{"id": "CVE-2024-FAKE"}]
    mock_fophp.return_value = [
        {"id": "CVE-2024-FAKE", "ranges": [[">=1.0.0", "<1.5.0"]]},
    ]
    mock_fetch.return_value = {
        "package": "vendor/legacy",
        "latest_version": "1.0.0",
        "published_by_version": {},
    }

    from scori._types import Dependency

    dep = Dependency(
        name="vendor/legacy", version_spec="1.0.0", source_file="composer.json"
    )
    result = compute_php(dep, project_root=tmp_path)
    assert result["cve_current"] == 1


# ---------------------------------------------------------------------------
# FriendsOfPHP Security Advisories
# ---------------------------------------------------------------------------


def test_fophp_matches_version_in_range() -> None:
    assert _fophp_matches_version("1.2.0", [[">=1.0.0", "<1.5.0"]]) is True


def test_fophp_matches_version_outside_range() -> None:
    assert _fophp_matches_version("2.0.0", [[">=1.0.0", "<1.5.0"]]) is False


def test_fophp_matches_version_multiple_ranges() -> None:
    ranges = [[">=1.0.0", "<1.5.0"], [">=3.0.0", "<3.2.0"]]
    assert _fophp_matches_version("3.1.0", ranges) is True


def test_fophp_matches_version_invalid_specifier_is_skipped() -> None:
    assert _fophp_matches_version("1.0.0", [["not-a-real-constraint!!"]]) is False


def test_fophp_matches_version_invalid_version_returns_false() -> None:
    assert _fophp_matches_version("not-a-version", [[">=1.0.0"]]) is False


@patch("scori.php.requests.get")
def test_fetch_fophp_advisories_parses_yaml(mock_get: Any, tmp_path: Path) -> None:
    import scori.php as php_mod

    php_mod.CACHE_DIR = tmp_path

    listing_resp = type(
        "R",
        (),
        {
            "ok": True,
            "status_code": 200,
            "headers": {},
            "json": lambda self: [
                {"name": "CVE-2024-FAKE.yaml", "type": "file"},
                {"name": "notes.txt", "type": "file"},
                {"name": "subdir", "type": "dir"},
            ],
        },
    )()
    yaml_resp = type(
        "R",
        (),
        {
            "ok": True,
            "text": (
                "title: Fake vulnerability\n"
                "cve: CVE-2024-FAKE\n"
                "branches:\n"
                "  1.x:\n"
                "    versions:\n"
                "      - '>=1.0.0'\n"
                "      - '<1.5.0'\n"
            ),
        },
    )()
    mock_get.side_effect = [listing_resp, yaml_resp]

    advisories = _fetch_fophp_advisories("vendor/legacy")
    assert advisories == [
        {"id": "CVE-2024-FAKE", "ranges": [[">=1.0.0", "<1.5.0"]]}
    ]


@patch("scori.php.requests.get")
def test_fetch_fophp_advisories_404_returns_empty(
    mock_get: Any, tmp_path: Path
) -> None:
    import scori.php as php_mod

    php_mod.CACHE_DIR = tmp_path
    mock_get.return_value = type(
        "R", (), {"ok": False, "status_code": 404, "headers": {}}
    )()

    assert _fetch_fophp_advisories("vendor/unknown") == []


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
def test_php_vuln_counts_dedupes_by_id(mock_osv_raw: Any, mock_fophp: Any) -> None:
    mock_osv_raw.return_value = [{"id": "CVE-2024-FAKE"}]
    mock_fophp.return_value = [
        {"id": "CVE-2024-FAKE", "ranges": [[">=1.0.0", "<1.5.0"]]},
    ]

    total, weighted, _ = _php_vuln_counts("vendor/legacy", "1.0.0")
    assert total == 1
    assert weighted == 1


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
def test_php_vuln_counts_adds_fophp_only_advisory(
    mock_osv_raw: Any, mock_fophp: Any
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = [
        {"id": "CVE-2024-FAKE", "ranges": [[">=1.0.0", "<1.5.0"]]},
    ]

    total, weighted, _ = _php_vuln_counts("vendor/legacy", "1.0.0")
    assert total == 1
    assert weighted == 1


@patch("scori.php._fetch_fophp_advisories")
@patch("scori.php._fetch_osv_raw")
def test_php_vuln_counts_skips_fophp_advisory_out_of_range(
    mock_osv_raw: Any, mock_fophp: Any
) -> None:
    mock_osv_raw.return_value = []
    mock_fophp.return_value = [
        {"id": "CVE-2024-FAKE", "ranges": [[">=2.0.0", "<2.5.0"]]},
    ]

    total, weighted, _ = _php_vuln_counts("vendor/legacy", "1.0.0")
    assert total == 0
    assert weighted == 0
