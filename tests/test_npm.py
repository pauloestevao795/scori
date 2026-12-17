"""Tests for the npm ecosystem adapter (scori.npm)."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import responses as rsps

from scori._types import Dependency
from scori.friction import _osv_cache
from scori.npm import (
    _expand_npmrc_env,
    _fetch_npm,
    _from_package_lock,
    _from_pnpm_lock,
    _from_yarn_lock,
    _npm_is_deprecated,
    _npm_months_outdated,
    _npm_registry_for,
    _NpmRegistry,
    _parse_npmrc,
    _resolve_version_npm,
    compute_npm,
    load_transitive_counts_npm,
    scan_npm,
)

# ---------------------------------------------------------------------------
# shared fixture data
# ---------------------------------------------------------------------------

_NPM_DATA: dict = {
    "name": "express",
    "dist-tags": {"latest": "4.18.2"},
    "time": {
        "4.18.0": "2022-04-29T00:00:00.000Z",
        "4.18.2": "2023-02-16T00:00:00.000Z",
    },
    "repository": {"type": "git", "url": "https://github.com/expressjs/express.git"},
    "deprecated_versions": [],
}

_FETCH_NPM_RETURN = {"npm": _NPM_DATA, "releases": [], "changelog": ""}


# ---------------------------------------------------------------------------
# scan_npm
# ---------------------------------------------------------------------------


def test_scan_npm_reads_dependencies(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"express": "^4.18.0", "lodash": "^4.17.21"},
        "devDependencies": {"jest": "^29.0.0"},
    }))
    deps = scan_npm(tmp_path)
    names = {d["name"] for d in deps}
    assert {"express", "lodash", "jest"} <= names


def test_scan_npm_records_version_spec(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"react": "^18.2.0"},
    }))
    deps = scan_npm(tmp_path)
    react = next(d for d in deps if d["name"] == "react")
    assert react["version_spec"] == "^18.2.0"
    assert react["source_file"] == "package.json"


def test_scan_npm_skips_node_modules(tmp_path: Path) -> None:
    nm = tmp_path / "node_modules" / "lodash"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text(json.dumps({"dependencies": {"evil": "1.0.0"}}))
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"safe": "1.0.0"}})
    )
    deps = scan_npm(tmp_path)
    names = {d["name"] for d in deps}
    assert "safe" in names
    assert "evil" not in names


def test_scan_npm_deduplicates_across_sections(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"react": "^18.0.0"},
        "devDependencies": {"react": "^18.0.0"},
    }))
    deps = scan_npm(tmp_path)
    assert len([d for d in deps if d["name"] == "react"]) == 1


def test_scan_npm_ignores_invalid_json(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("not json")
    deps = scan_npm(tmp_path)
    assert deps == []


# ---------------------------------------------------------------------------
# version resolution — package-lock.json
# ---------------------------------------------------------------------------


def test_from_package_lock_v2(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.2"}},
    }))
    assert _from_package_lock("express", tmp_path) == ["4.18.2"]


def test_from_package_lock_v1(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 1,
        "dependencies": {"express": {"version": "4.18.2"}},
    }))
    assert _from_package_lock("express", tmp_path) == ["4.18.2"]


def test_from_package_lock_missing_package(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {},
    }))
    assert _from_package_lock("express", tmp_path) == []


def test_from_package_lock_no_file(tmp_path: Path) -> None:
    assert _from_package_lock("express", tmp_path) == []


# ---------------------------------------------------------------------------
# version resolution — yarn.lock
# ---------------------------------------------------------------------------


def test_from_yarn_lock_classic(tmp_path: Path) -> None:
    (tmp_path / "yarn.lock").write_text(
        '"express@^4.18.0":\n'
        '  version "4.18.2"\n'
        '  resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz"\n'
    )
    assert _from_yarn_lock("express", tmp_path) == ["4.18.2"]


def test_from_yarn_lock_multi_spec(tmp_path: Path) -> None:
    (tmp_path / "yarn.lock").write_text(
        '"express@^4.17.0", "express@^4.18.0":\n'
        '  version "4.18.2"\n'
    )
    assert _from_yarn_lock("express", tmp_path) == ["4.18.2"]


def test_from_yarn_lock_no_file(tmp_path: Path) -> None:
    assert _from_yarn_lock("express", tmp_path) == []


# ---------------------------------------------------------------------------
# version resolution — pnpm-lock.yaml
# ---------------------------------------------------------------------------


def test_from_pnpm_lock(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '6.0'\n"
        "packages:\n"
        "  /express@4.18.2:\n"
        "    resolution: {integrity: sha512-xxx}\n"
    )
    assert _from_pnpm_lock("express", tmp_path) == ["4.18.2"]


def test_from_pnpm_lock_no_slash_prefix(tmp_path: Path) -> None:
    (tmp_path / "pnpm-lock.yaml").write_text(
        "snapshots:\n"
        "  express@4.18.2:\n"
        "    dependencies:\n"
    )
    assert _from_pnpm_lock("express", tmp_path) == ["4.18.2"]


def test_from_pnpm_lock_no_file(tmp_path: Path) -> None:
    assert _from_pnpm_lock("express", tmp_path) == []


# ---------------------------------------------------------------------------
# resolve_version_npm — spec extraction fallback
# ---------------------------------------------------------------------------


def test_resolve_version_from_caret_spec(tmp_path: Path) -> None:
    assert _resolve_version_npm("express", "^4.18.0", tmp_path) == "4.18.0"


def test_resolve_version_from_tilde_spec(tmp_path: Path) -> None:
    assert _resolve_version_npm("express", "~4.18.0", tmp_path) == "4.18.0"


def test_resolve_version_exact_spec(tmp_path: Path) -> None:
    assert _resolve_version_npm("express", "4.18.0", tmp_path) == "4.18.0"


def test_resolve_version_wildcard_falls_back(tmp_path: Path) -> None:
    assert _resolve_version_npm("express", "*", tmp_path) == "0.0.0"


def test_resolve_version_lockfile_wins_over_spec(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.2"}},
    }))
    assert _resolve_version_npm("express", "^4.18.0", tmp_path) == "4.18.2"


# ---------------------------------------------------------------------------
# transitive counts
# ---------------------------------------------------------------------------


def test_load_transitive_counts_npm(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {
            "node_modules/express": {
                "version": "4.18.2",
                "dependencies": {"body-parser": "^1.20.0", "accepts": "^1.3.0"},
            },
            "node_modules/koa": {
                "version": "2.14.2",
                "dependencies": {"accepts": "^1.3.0"},
            },
        },
    }))
    counts = load_transitive_counts_npm(tmp_path)
    assert counts["accepts"] == 2
    assert counts["body-parser"] == 1


def test_load_transitive_counts_npm_no_lockfile(tmp_path: Path) -> None:
    assert load_transitive_counts_npm(tmp_path) == {}


# ---------------------------------------------------------------------------
# npm metadata helpers
# ---------------------------------------------------------------------------


def test_npm_months_outdated_known_version() -> None:
    npm_data = {"time": {"4.18.0": "2020-01-01T00:00:00.000Z"}}
    months = _npm_months_outdated(npm_data, "4.18.0")
    assert months > 12  # well over a year ago


def test_npm_months_outdated_unknown_version() -> None:
    assert _npm_months_outdated({"time": {}}, "9.9.9") == 0.0


def test_npm_is_deprecated_true() -> None:
    assert _npm_is_deprecated({"deprecated_versions": ["4.18.0"]}, "4.18.0") is True


def test_npm_is_deprecated_false() -> None:
    assert _npm_is_deprecated({"deprecated_versions": []}, "4.18.0") is False


# ---------------------------------------------------------------------------
# compute_npm
# ---------------------------------------------------------------------------


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_basic(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_NPM_RETURN  # type: ignore[attr-defined]
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)

    assert result["name"] == "express"
    assert result["current_version"] == "4.18.0"
    assert result["latest_version"] == "4.18.2"
    assert result["version_jump"] == "patch"
    assert 0 <= result["score"] <= 100
    assert result["label"] in ("Low", "Medium", "High", "Critical")
    assert result["yanked"] is False


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_flags_typosquat_of_popular_package(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("expresss", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("expresss", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_NPM_RETURN  # type: ignore[attr-defined]
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/expresss": {"version": "4.18.0"}},
    }))
    dep = Dependency(
        name="expresss", version_spec="^4.18.0", source_file="package.json"
    )
    result = compute_npm(dep, project_root=tmp_path)

    assert result["typosquat_risk"] is True
    assert result["typosquat_similar_to"] == "express"


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_legitimate_package_not_flagged_as_typosquat(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_NPM_RETURN  # type: ignore[attr-defined]
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)

    assert result["typosquat_risk"] is False
    assert result["typosquat_similar_to"] is None


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_private_package_unresolved_latest(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    """A private npm registry package with no public dist-tags.latest
    resolves latest_version to "0.0.0" — regression for the same bug as
    Maven: this must not be scored as a fabricated major-jump update just
    because a real current_version compares "greater" than "0.0.0"."""
    _osv_cache.clear()
    _osv_cache[("@acme/internal-lib", "2.4.0", "npm")] = (0, 0, [])
    _osv_cache[("@acme/internal-lib", "0.0.0", "npm")] = (0, 0, [])
    mock_fetch.return_value = {
        "npm": {"name": "@acme/internal-lib", "dist-tags": {}, "time": {}},
        "releases": [],
        "changelog": "",
    }
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/@acme/internal-lib": {"version": "2.4.0"}},
    }))
    dep = Dependency(
        name="@acme/internal-lib", version_spec="^2.4.0", source_file="package.json"
    )
    result = compute_npm(dep, project_root=tmp_path)

    assert result["current_version"] == "2.4.0"
    assert result["latest_version"] == "0.0.0"
    assert result["version_jump"] == "unknown"
    assert result["score"] == 0
    assert result["label"] == "Unknown"


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_deprecated_adds_score(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    deprecated_data = {
        "npm": {**_NPM_DATA, "deprecated_versions": ["4.18.0"]},
        "releases": [],
        "changelog": "",
    }
    mock_fetch.return_value = deprecated_data  # type: ignore[attr-defined]
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)
    assert result["yanked"] is True


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_cve_score(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    _osv_cache.clear()
    # current has 2 CVEs, latest has 0 → should add cve_pts
    _osv_cache[("lodash", "4.17.20", "npm")] = (2, 2, ["CWE-79"])
    _osv_cache[("lodash", "4.17.21", "npm")] = (0, 0, [])
    lodash_data: dict = {
        "npm": {
            "name": "lodash",
            "dist-tags": {"latest": "4.17.21"},
            "time": {
                "4.17.20": "2020-01-01T00:00:00.000Z",
                "4.17.21": "2021-01-01T00:00:00.000Z",
            },
            "repository": {},
            "deprecated_versions": [],
        },
        "releases": [],
        "changelog": "",
    }
    mock_fetch.return_value = lodash_data  # type: ignore[attr-defined]
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/lodash": {"version": "4.17.20"}},
    }))
    dep = Dependency(name="lodash", version_spec="^4.17.20", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)
    assert result["cve_current"] == 2
    assert result["cve_latest"] == 0
    assert result["score"] > 0


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_transitive_affects_score(
    mock_fetch: object, mock_install_risk: object, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_NPM_RETURN  # type: ignore[attr-defined]
    mock_install_risk.return_value = (None, [])  # type: ignore[attr-defined]

    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result_low = compute_npm(dep, transitive_affected=0, project_root=tmp_path)
    result_high = compute_npm(dep, transitive_affected=5, project_root=tmp_path)
    assert result_high["score"] > result_low["score"]


@patch("scori.npm._fetch_npm")
def test_compute_npm_registry_unavailable_label_is_unknown(
    mock_fetch: object, tmp_path: Path
) -> None:
    """Regression: a registry that's entirely unreachable (network error,
    non-JSON response, ...) must report label="Unknown", not "Low" — "Low"
    implies a real assessment was made and friction is minimal, when in
    fact nothing could be checked at all."""
    mock_fetch.return_value = {  # type: ignore[attr-defined]
        "npm": {},
        "releases": [],
        "changelog": "",
        "_unavailable": True,
    }
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")

    result = compute_npm(dep, project_root=tmp_path)

    assert result["score"] == 0
    assert result["label"] == "Unknown"
    assert result["version_jump"] == "unknown"


# ---------------------------------------------------------------------------
# .npmrc / private registry resolution
# ---------------------------------------------------------------------------


def test_parse_npmrc_skips_comments_and_blank_lines(tmp_path: Path) -> None:
    npmrc = tmp_path / ".npmrc"
    npmrc.write_text(
        "\n".join([
            "# a comment",
            "; also a comment",
            "",
            "registry=https://npm.example.com/",
            "@acme:registry=https://npm.example.com/",
        ])
    )
    settings = _parse_npmrc(npmrc)
    assert settings == {
        "registry": "https://npm.example.com/",
        "@acme:registry": "https://npm.example.com/",
    }


def test_parse_npmrc_missing_file_returns_empty(tmp_path: Path) -> None:
    assert _parse_npmrc(tmp_path / "missing.npmrc") == {}


def test_expand_npmrc_env_interpolates_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NPM_TOKEN", "sekret")
    assert _expand_npmrc_env("${NPM_TOKEN}") == "sekret"


def test_expand_npmrc_env_missing_variable_becomes_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DOES_NOT_EXIST", raising=False)
    assert _expand_npmrc_env("${DOES_NOT_EXIST}") == ""


def test_npm_registry_for_scoped_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scori.npm as npm_module

    monkeypatch.setattr(npm_module, "_NPMRC_USER_PATH", tmp_path / "missing-home-npmrc")
    npmrc = tmp_path / ".npmrc"
    npmrc.write_text(
        "\n".join([
            "@acme:registry=https://npm.internal.example/",
            "//npm.internal.example/:_authToken=${NPM_TOKEN}",
        ])
    )
    monkeypatch.setenv("NPM_TOKEN", "tok123")

    registry = _npm_registry_for("@acme/internal-lib", tmp_path)

    assert registry == _NpmRegistry(url="https://npm.internal.example", token="tok123")


def test_npm_registry_for_falls_back_to_unscoped_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scori.npm as npm_module

    monkeypatch.setattr(npm_module, "_NPMRC_USER_PATH", tmp_path / "missing-home-npmrc")
    npmrc = tmp_path / ".npmrc"
    npmrc.write_text("registry=https://npm.internal.example/\n")

    registry = _npm_registry_for("some-public-looking-pkg", tmp_path)

    assert registry == _NpmRegistry(url="https://npm.internal.example", token=None)


def test_npm_registry_for_project_overrides_user_level(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scori.npm as npm_module

    user_npmrc = tmp_path / "home.npmrc"
    user_npmrc.write_text("registry=https://npm.user-level.example/\n")
    monkeypatch.setattr(npm_module, "_NPMRC_USER_PATH", user_npmrc)

    project_dir = tmp_path / "project"
    project_dir.mkdir()
    (project_dir / ".npmrc").write_text(
        "registry=https://npm.project-level.example/\n"
    )

    registry = _npm_registry_for("some-pkg", project_dir)

    assert registry is not None
    assert registry.url == "https://npm.project-level.example"


def test_npm_registry_for_no_npmrc_returns_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scori.npm as npm_module

    monkeypatch.setattr(npm_module, "_NPMRC_USER_PATH", tmp_path / "missing-home-npmrc")
    assert _npm_registry_for("some-pkg", tmp_path / "no-npmrc-here") is None


@patch("scori.npm._npm_registry_for")
def test_fetch_npm_uses_resolved_private_registry(mock_registry: Any) -> None:
    from scori.npm import _npm_cache_path

    mock_registry.return_value = _NpmRegistry(
        url="https://npm.internal.example", token="tok123"
    )
    cache_path = _npm_cache_path("@acme/internal-lib")
    cache_path.unlink(missing_ok=True)

    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://npm.internal.example/@acme/internal-lib",
                json={
                    "name": "@acme/internal-lib",
                    "dist-tags": {"latest": "2.5.0"},
                    "time": {},
                },
                status=200,
            )
            result = _fetch_npm("@acme/internal-lib")
            sent = rsp.calls[0].request

        assert sent.headers["Authorization"] == "Bearer tok123"
        assert result["npm"]["dist-tags"]["latest"] == "2.5.0"
    finally:
        cache_path.unlink(missing_ok=True)


def test_fetch_npm_extracts_license_field() -> None:
    from scori.npm import _npm_cache_path

    cache_path = _npm_cache_path("license-test-pkg")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://registry.npmjs.org/license-test-pkg",
                json={
                    "name": "license-test-pkg",
                    "dist-tags": {"latest": "1.0.0"},
                    "time": {},
                    "license": "MIT",
                },
                status=200,
            )
            result = _fetch_npm("license-test-pkg")
        assert result["npm"]["license"] == "MIT"
    finally:
        cache_path.unlink(missing_ok=True)


def test_fetch_npm_legacy_licenses_array_fallback() -> None:
    from scori.npm import _npm_cache_path

    cache_path = _npm_cache_path("legacy-license-pkg")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://registry.npmjs.org/legacy-license-pkg",
                json={
                    "name": "legacy-license-pkg",
                    "dist-tags": {"latest": "1.0.0"},
                    "time": {},
                    "licenses": [{"type": "Apache-2.0", "url": "https://..."}],
                },
                status=200,
            )
            result = _fetch_npm("legacy-license-pkg")
        assert result["npm"]["license"] == "Apache-2.0"
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# install-script risk
# ---------------------------------------------------------------------------


def test_npm_install_script_risk_flags_postinstall_hook() -> None:
    from scori.npm import _npm_install_script_risk, _npm_scripts_cache_path

    cache_path = _npm_scripts_cache_path("evil-pkg", "1.0.0")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://registry.npmjs.org/evil-pkg/1.0.0",
                json={
                    "name": "evil-pkg",
                    "version": "1.0.0",
                    "scripts": {
                        "postinstall": "node ./scripts/collect-env-vars.js",
                        "test": "jest",
                    },
                },
                status=200,
            )
            risk, signals = _npm_install_script_risk("evil-pkg", "1.0.0")
        assert risk is True
        assert any("postinstall" in s for s in signals)
        assert not any("test" in s for s in signals)
    finally:
        cache_path.unlink(missing_ok=True)


def test_npm_install_script_risk_clean_package_not_flagged() -> None:
    from scori.npm import _npm_install_script_risk, _npm_scripts_cache_path

    cache_path = _npm_scripts_cache_path("clean-pkg", "1.0.0")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://registry.npmjs.org/clean-pkg/1.0.0",
                json={
                    "name": "clean-pkg",
                    "version": "1.0.0",
                    "scripts": {"test": "jest", "prepare": "husky install"},
                },
                status=200,
            )
            risk, signals = _npm_install_script_risk("clean-pkg", "1.0.0")
        assert risk is False
        assert signals == []
    finally:
        cache_path.unlink(missing_ok=True)


def test_npm_install_script_risk_unresolved_version_is_none() -> None:
    from scori.npm import _npm_install_script_risk

    risk, signals = _npm_install_script_risk("whatever", "0.0.0")
    assert risk is None
    assert signals == []


def test_npm_install_script_risk_fetch_failure_is_none_not_cached() -> None:
    from scori.npm import _npm_install_script_risk, _npm_scripts_cache_path

    cache_path = _npm_scripts_cache_path("unreachable-pkg", "1.0.0")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://registry.npmjs.org/unreachable-pkg/1.0.0",
                status=500,
            )
            risk, signals = _npm_install_script_risk("unreachable-pkg", "1.0.0")
        assert risk is None
        assert signals == []
        assert not cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# OpenSSF Scorecard
# ---------------------------------------------------------------------------


@patch("scori.npm._fetch_days_since_last_commit")
@patch("scori.npm._fetch_active_maintainers")
@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_scorecard_score")
@patch("scori.npm._fetch_npm")
def test_compute_npm_includes_scorecard_score(
    mock_fetch: Any,
    mock_scorecard: Any,
    mock_install_risk: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = {
        **_FETCH_NPM_RETURN,
        "owner_repo": ("expressjs", "express"),
    }
    mock_scorecard.return_value = 6.1
    mock_install_risk.return_value = (None, [])
    mock_maintainers.return_value = None
    mock_last_commit.return_value = None

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)

    assert result["scorecard_score"] == 6.1
    mock_scorecard.assert_called_once_with("expressjs", "express")


@patch("scori.npm._fetch_days_since_last_commit")
@patch("scori.npm._fetch_active_maintainers")
@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_includes_maintainer_signals(
    mock_fetch: Any,
    mock_install_risk: Any,
    mock_maintainers: Any,
    mock_last_commit: Any,
    tmp_path: Path,
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = {
        **_FETCH_NPM_RETURN,
        "owner_repo": ("expressjs", "express"),
    }
    mock_install_risk.return_value = (None, [])
    mock_maintainers.return_value = 3
    mock_last_commit.return_value = 45

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)

    assert result["active_maintainers"] == 3
    assert result["days_since_last_commit"] == 45
    mock_maintainers.assert_called_once_with("expressjs", "express")


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_scorecard_score")
@patch("scori.npm._fetch_npm")
def test_compute_npm_scorecard_none_without_owner_repo(
    mock_fetch: Any, mock_scorecard: Any, mock_install_risk: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = _FETCH_NPM_RETURN
    mock_install_risk.return_value = (None, [])

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)

    assert result["scorecard_score"] is None
    mock_scorecard.assert_not_called()


@patch("scori.npm._npm_install_script_risk")
@patch("scori.npm._fetch_npm")
def test_compute_npm_includes_license(
    mock_fetch: Any, mock_install_risk: Any, tmp_path: Path
) -> None:
    _osv_cache.clear()
    _osv_cache[("express", "4.18.0", "npm")] = (0, 0, [])
    _osv_cache[("express", "4.18.2", "npm")] = (0, 0, [])
    mock_fetch.return_value = {
        **_FETCH_NPM_RETURN,
        "npm": {**_NPM_DATA, "license": "MIT"},
    }
    mock_install_risk.return_value = (None, [])

    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/express": {"version": "4.18.0"}},
    }))
    dep = Dependency(name="express", version_spec="^4.18.0", source_file="package.json")
    result = compute_npm(dep, project_root=tmp_path)

    assert result["license"] == "MIT"
    # unset until apply_license_compliance runs
    assert result["license_incompatible"] is None
