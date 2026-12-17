from pathlib import Path

from scori._types import FrictionResult
from scori.license_policy import (
    apply_license_compliance,
    classify,
    detect_project_license,
    is_incompatible,
    to_spdx_id,
)


def _result(name: str = "pkg", license: str | None = None) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version="1.0.0",
        latest_version="1.0.0",
        score=0,
        label="Low",  # type: ignore[arg-type]
        version_jump="patch",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=0.0,
        yanked=False,
        recommendation="Safe to update",
        cve_current=0,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=license,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
    )


# ---------------------------------------------------------------------------
# classify()
# ---------------------------------------------------------------------------


def test_classify_none_and_empty_is_unknown() -> None:
    assert classify(None) == "unknown"
    assert classify("") == "unknown"
    assert classify("   ") == "unknown"


def test_classify_exact_spdx_ids() -> None:
    assert classify("MIT") == "permissive"
    assert classify("Apache-2.0") == "permissive"
    assert classify("BSD-3-Clause") == "permissive"
    assert classify("LGPL-3.0-or-later") == "weak-copyleft"
    assert classify("MPL-2.0") == "weak-copyleft"
    assert classify("GPL-3.0-only") == "copyleft"
    assert classify("AGPL-3.0-only") == "copyleft"


def test_classify_is_case_insensitive() -> None:
    assert classify("mit") == "permissive"
    assert classify("gpl-3.0-only") == "copyleft"


def test_classify_common_aliases() -> None:
    assert classify("GPLv3") == "copyleft"
    assert classify("GPL-3") == "copyleft"
    assert classify("Apache 2.0") == "permissive"
    assert classify("AGPLv3") == "copyleft"


def test_classify_free_text_fallback() -> None:
    assert classify("GNU General Public License v3.0") == "copyleft"
    assert classify("GNU Lesser General Public License v3.0") == "weak-copyleft"
    assert classify("GNU Affero General Public License v3.0") == "copyleft"
    assert classify("MIT License") == "permissive"
    assert classify("Mozilla Public License 2.0") == "weak-copyleft"


def test_classify_unrecognized_text_is_unknown() -> None:
    assert classify("Some Custom Proprietary License") == "unknown"


# ---------------------------------------------------------------------------
# to_spdx_id()
# ---------------------------------------------------------------------------


def test_to_spdx_id_recognizes_known_identifiers() -> None:
    assert to_spdx_id("MIT") == "MIT"
    assert to_spdx_id("GPLv3") == "GPL-3.0-OR-LATER"


def test_to_spdx_id_none_for_free_text() -> None:
    assert to_spdx_id("https://licenses.nuget.org/MIT") is None
    assert to_spdx_id("Some Custom License") is None


# ---------------------------------------------------------------------------
# is_incompatible()
# ---------------------------------------------------------------------------


def test_is_incompatible_none_when_dependency_license_unresolved() -> None:
    assert is_incompatible(None, "permissive") is None
    assert is_incompatible("", "permissive") is None


def test_is_incompatible_copyleft_in_permissive_project() -> None:
    assert is_incompatible("GPL-3.0-only", "permissive") is True


def test_is_incompatible_weak_copyleft_never_flagged() -> None:
    assert is_incompatible("LGPL-3.0-or-later", "permissive") is False
    assert is_incompatible("MPL-2.0", "permissive") is False


def test_is_incompatible_permissive_dependency_always_compatible() -> None:
    assert is_incompatible("MIT", "permissive") is False
    assert is_incompatible("MIT", "copyleft") is False


def test_is_incompatible_unknown_project_license_never_flags() -> None:
    assert is_incompatible("GPL-3.0-only", "unknown") is False


def test_is_incompatible_copyleft_project_not_flagged() -> None:
    assert is_incompatible("GPL-3.0-only", "copyleft") is False


def test_is_incompatible_deny_list_overrides_category() -> None:
    assert is_incompatible("MIT", "permissive", frozenset({"MIT"})) is True


def test_is_incompatible_deny_list_applies_even_with_unknown_project() -> None:
    assert (
        is_incompatible("GPL-3.0-only", "unknown", frozenset({"GPL-3.0-ONLY"})) is True
    )


# ---------------------------------------------------------------------------
# detect_project_license()
# ---------------------------------------------------------------------------


def test_detect_project_license_pyproject_string(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = "MIT"\n'
    )
    assert detect_project_license(tmp_path) == "MIT"


def test_detect_project_license_pyproject_classifier(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\n'
        'classifiers = ["License :: OSI Approved :: MIT License"]\n'
    )
    assert detect_project_license(tmp_path) == "MIT License"


def test_detect_project_license_package_json(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "x", "license": "Apache-2.0"}')
    assert detect_project_license(tmp_path) == "Apache-2.0"


def test_detect_project_license_cargo_toml(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "x"\nlicense = "MIT"\n')
    assert detect_project_license(tmp_path) == "MIT"


def test_detect_project_license_composer_json(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text('{"name": "x/y", "license": "MIT"}')
    assert detect_project_license(tmp_path) == "MIT"


def test_detect_project_license_composer_json_array(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text('{"name": "x/y", "license": ["MIT"]}')
    assert detect_project_license(tmp_path) == "MIT"


def test_detect_project_license_pom_xml(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project>"
        "<licenses><license><name>Apache License 2.0</name></license></licenses>"
        "</project>"
    )
    assert detect_project_license(tmp_path) == "Apache License 2.0"


def test_detect_project_license_no_manifest(tmp_path: Path) -> None:
    assert detect_project_license(tmp_path) is None


def test_detect_project_license_priority_order(tmp_path: Path) -> None:
    """pyproject.toml wins over package.json when both exist."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = "MIT"\n'
    )
    (tmp_path / "package.json").write_text('{"name": "x", "license": "Apache-2.0"}')
    assert detect_project_license(tmp_path) == "MIT"


# ---------------------------------------------------------------------------
# apply_license_compliance()
# ---------------------------------------------------------------------------


def test_apply_license_compliance_flags_copyleft(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = "MIT"\n'
    )
    results = [_result("gpl-dep", license="GPL-3.0-only")]
    apply_license_compliance(results, tmp_path)
    assert results[0]["license_incompatible"] is True


def test_apply_license_compliance_compatible(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = "MIT"\n'
    )
    results = [_result("mit-dep", license="MIT")]
    apply_license_compliance(results, tmp_path)
    assert results[0]["license_incompatible"] is False


def test_apply_license_compliance_unresolved_license_is_none(tmp_path: Path) -> None:
    results = [_result("unknown-dep", license=None)]
    apply_license_compliance(results, tmp_path)
    assert results[0]["license_incompatible"] is None


def test_apply_license_compliance_uses_config_override(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[license]\nproject = "MIT"\n')
    results = [_result("gpl-dep", license="GPL-3.0-only")]
    apply_license_compliance(results, tmp_path)
    assert results[0]["license_incompatible"] is True


def test_apply_license_compliance_uses_deny_list(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[license]\ndeny = ["MIT"]\n')
    results = [_result("mit-dep", license="MIT")]
    apply_license_compliance(results, tmp_path)
    assert results[0]["license_incompatible"] is True
