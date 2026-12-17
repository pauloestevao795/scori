import argparse
from pathlib import Path
from unittest.mock import patch

from scori.__main__ import _cmd_check
from scori._registry import load_ecosystem
from scori._types import FrictionResult


def setup_function() -> None:
    load_ecosystem.cache_clear()


def _result(
    name: str = "pkg",
    score: int = 20,
    label: str = "Low",
    cve_current: int = 0,
    install_script_risk: bool | None = None,
) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version="1.0.0",
        latest_version="1.1.0",
        score=score,
        label=label,  # type: ignore[arg-type]
        version_jump="minor",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=1.0,
        yanked=False,
        recommendation="Safe to update",
        cve_current=cve_current,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=None,
        license_incompatible=None,
        install_script_risk=install_script_risk,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )


def _ns(path: str, threshold: int = 75, lang: str = "python") -> argparse.Namespace:
    return argparse.Namespace(path=path, threshold=threshold, lang=lang)


def _write_requirements(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("demo==1.0.0\n")


def test_legacy_threshold_fails_over_score(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result(score=90)):
        rc = _cmd_check(_ns(str(tmp_path), threshold=75))
    assert rc == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    assert "threshold" in out


def test_legacy_threshold_passes_under_score(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result(score=10)):
        rc = _cmd_check(_ns(str(tmp_path), threshold=75))
    assert rc == 0
    out = capsys.readouterr().out
    assert "no rules fired" in out


def test_explicit_fail_rule_combines_with_legacy_threshold(
    tmp_path: Path, capsys
) -> None:
    _write_requirements(tmp_path)
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "install-risk"\n'
        "if = { install_script_risk = true }\n"
        'action = "fail"\n'
    )
    # Score is well under the default threshold, but the dependency has a
    # risky install script — the explicit rule must still fire on top of
    # the (non-firing) legacy threshold rule.
    with patch(
        "scori.__main__.compute",
        return_value=_result(score=5, install_script_risk=True),
    ):
        rc = _cmd_check(_ns(str(tmp_path)))
    assert rc == 1
    out = capsys.readouterr().out
    assert "install-risk" in out
    assert "FAIL" in out


def test_warn_rule_does_not_affect_exit_code(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "install-risk"\n'
        "if = { install_script_risk = true }\n"
        'action = "warn"\n'
    )
    with patch(
        "scori.__main__.compute",
        return_value=_result(score=5, install_script_risk=True),
    ):
        rc = _cmd_check(_ns(str(tmp_path)))
    assert rc == 0
    out = capsys.readouterr().out
    assert "WARN" in out
    assert "install-risk" in out


def test_malformed_rule_is_skipped_not_crashed(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    (tmp_path / ".scori.toml").write_text(
        '[[check.rule]]\nname = "broken"\naction = "fail"\n'
    )
    with patch("scori.__main__.compute", return_value=_result(score=5)):
        rc = _cmd_check(_ns(str(tmp_path)))
    assert rc == 0
