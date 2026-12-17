import argparse
import json
from pathlib import Path
from unittest.mock import patch

from scori.__main__ import _cmd_fix, _cmd_order, _cmd_update
from scori._registry import load_ecosystem
from scori._types import FrictionResult

_POM_JUNIT = (
    '<project xmlns="http://maven.apache.org/POM/4.0.0">'
    "<dependencies>"
    "<dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
    "<version>4.13.2</version></dependency>"
    "</dependencies></project>"
)


def setup_function() -> None:
    load_ecosystem.cache_clear()


def _result(name: str, current: str, latest: str, score: int = 10) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version=current,
        latest_version=latest,
        score=score,
        label="Low",  # type: ignore[arg-type]
        version_jump="minor",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=0.0,
        yanked=False,
        recommendation="Safe to update",
        cve_current=0,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=None,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
    )


def _update_ns(
    path: str, apply: bool = False, lang: str = "auto"
) -> argparse.Namespace:
    return argparse.Namespace(
        path=path,
        dry_run=not apply,
        apply=apply,
        rollback=False,
        max_friction=None,
        lang=lang,
    )


def test_cmd_update_lang_npm_writes_package_json(tmp_path: Path, capsys) -> None:
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    with patch(
        "scori.npm.compute_npm",
        return_value=_result("lodash", "4.17.20", "4.17.21"),
    ):
        rc = _cmd_update(_update_ns(str(tmp_path), apply=True, lang="npm"))
    assert rc == 0
    assert '"4.17.21"' in pkg.read_text(encoding="utf-8")


def test_cmd_update_auto_skips_unwritable_ecosystem(tmp_path: Path, capsys) -> None:
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(_POM_JUNIT, encoding="utf-8")

    with (
        patch(
            "scori.npm.compute_npm",
            return_value=_result("lodash", "4.17.20", "4.17.21"),
        ),
        patch(
            "scori.java.compute_java",
            return_value=_result("junit:junit", "4.13.2", "4.13.3"),
        ),
    ):
        rc = _cmd_update(_update_ns(str(tmp_path), apply=True, lang="auto"))

    assert rc == 0
    assert '"4.17.21"' in pkg.read_text(encoding="utf-8")
    assert "4.13.3" not in (tmp_path / "pom.xml").read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "junit:junit" in out
    assert "not yet supported" in out


def test_cmd_order_lang_npm(tmp_path: Path, capsys) -> None:
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "^4.17.20"}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    ns = argparse.Namespace(path=str(tmp_path), stub_diff=False, lang="npm")
    with patch(
        "scori.npm.compute_npm",
        return_value=_result("lodash", "4.17.20", "4.17.21"),
    ):
        rc = _cmd_order(ns)
    assert rc == 0
    out = capsys.readouterr().out
    assert "lodash" in out


def test_cmd_fix_lang_npm_dry_run_shows_table(tmp_path: Path, capsys) -> None:
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "^4.17.20"}},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    ns = argparse.Namespace(
        path=str(tmp_path), apply=False, max_friction=None, lang="npm"
    )
    with patch(
        "scori.npm.compute_npm",
        return_value=_result("lodash", "4.17.20", "4.17.21"),
    ):
        rc = _cmd_fix(ns)
    assert rc == 0
    out = capsys.readouterr().out
    assert "lodash" in out
    assert "Dry run" in out
