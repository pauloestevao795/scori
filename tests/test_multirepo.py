import argparse
import json
from pathlib import Path
from unittest.mock import patch

from scori.__main__ import _cmd_check, _cmd_friction
from scori._registry import load_ecosystem
from scori._types import FrictionResult
from scori.multirepo import resolve_paths


def setup_function() -> None:
    load_ecosystem.cache_clear()


def _result(name: str = "pkg", score: int = 10) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version="1.0.0",
        latest_version="1.1.0",
        score=score,
        label="Low" if score < 25 else "Critical",  # type: ignore[arg-type]
        version_jump="minor",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=1.0,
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
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )


def _write_requirements(root: Path, name: str = "demo") -> None:
    (root / "requirements.txt").write_text(f"{name}==1.0.0\n")


# ---------------------------------------------------------------------------
# resolve_paths — pure function
# ---------------------------------------------------------------------------


def test_resolve_paths_defaults_to_dot() -> None:
    assert resolve_paths(None, None) == ["."]


def test_resolve_paths_accepts_plain_string() -> None:
    # every pre-multi-repo caller/test fixture passes a bare string
    assert resolve_paths("repo-a", None) == ["repo-a"]


def test_resolve_paths_merges_repeated_flag() -> None:
    assert resolve_paths(["repo-a", "repo-b"], None) == ["repo-a", "repo-b"]


def test_resolve_paths_reads_paths_file_skipping_comments_and_blanks(
    tmp_path: Path,
) -> None:
    f = tmp_path / "repos.txt"
    f.write_text("repo-a\n# a comment\n\nrepo-b  # trailing comment\n")
    assert resolve_paths(None, str(f)) == ["repo-a", "repo-b"]


def test_resolve_paths_composes_flag_and_file(tmp_path: Path) -> None:
    f = tmp_path / "repos.txt"
    f.write_text("repo-b\nrepo-c\n")
    assert resolve_paths(["repo-a"], str(f)) == ["repo-a", "repo-b", "repo-c"]


def test_resolve_paths_deduplicates_preserving_order() -> None:
    assert resolve_paths(["a", "b", "a"], None) == ["a", "b"]


# ---------------------------------------------------------------------------
# scori friction — single --path is unchanged, multi --path aggregates
# ---------------------------------------------------------------------------


def _friction_ns(
    path: object, paths_file: str | None = None, fmt: str = "table"
) -> argparse.Namespace:
    return argparse.Namespace(
        path=path,
        paths_file=paths_file,
        format=fmt,
        ci=False,
        threshold=75,
        summarise=False,
        stub_diff=False,
        lang="python",
        include_prereleases=False,
    )


def test_friction_single_path_unchanged_output(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result("demo", score=10)):
        rc = _cmd_friction(_friction_ns([str(tmp_path)]))
    assert rc == 0
    out = capsys.readouterr().out
    assert "demo" in out
    # single-repo output never prints a repo heading
    assert "Repo:" not in out


def test_friction_multi_path_json_labels_each_result_by_repo(
    tmp_path: Path, capsys
) -> None:
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    _write_requirements(repo_a, "pkg-a")
    _write_requirements(repo_b, "pkg-b")

    with patch("scori.__main__.compute", return_value=_result("demo", score=10)):
        rc = _cmd_friction(
            _friction_ns([str(repo_a), str(repo_b)], fmt="json")
        )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 2
    assert {d["repo"] for d in data} == {str(repo_a), str(repo_b)}
    assert all(d["name"] == "demo" for d in data)


def test_friction_multi_path_table_shows_repo_headings(
    tmp_path: Path, capsys
) -> None:
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    _write_requirements(repo_a)
    _write_requirements(repo_b)

    with patch("scori.__main__.compute", return_value=_result("demo", score=10)):
        rc = _cmd_friction(_friction_ns([str(repo_a), str(repo_b)]))
    assert rc == 0
    out = capsys.readouterr().out.replace("\n", "")
    assert str(repo_a) in out
    assert str(repo_b) in out


def test_friction_multi_path_ci_fails_if_any_repo_exceeds_its_own_threshold(
    tmp_path: Path, capsys
) -> None:
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    _write_requirements(repo_a)
    _write_requirements(repo_b)
    # repo_a has a stricter threshold via its own .scori.toml
    (repo_a / ".scori.toml").write_text('[scori]\nthreshold = 5\n')

    ns = _friction_ns([str(repo_a), str(repo_b)])
    ns.ci = True
    with patch("scori.__main__.compute", return_value=_result("demo", score=10)):
        rc = _cmd_friction(ns)
    assert rc == 1
    out = capsys.readouterr().out.replace("\n", "")
    assert str(repo_a) in out
    assert "exceeded threshold 5" in out


def test_friction_multi_path_paths_file(tmp_path: Path, capsys) -> None:
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    _write_requirements(repo_a)
    _write_requirements(repo_b)
    paths_file = tmp_path / "repos.txt"
    paths_file.write_text(f"{repo_a}\n# a comment\n\n{repo_b}\n")

    with patch("scori.__main__.compute", return_value=_result("demo", score=10)):
        rc = _cmd_friction(_friction_ns(None, paths_file=str(paths_file), fmt="json"))
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert {d["repo"] for d in data} == {str(repo_a), str(repo_b)}


# ---------------------------------------------------------------------------
# scori check — aggregate exit code across repos, each repo's own config
# ---------------------------------------------------------------------------


def _check_ns(path: object, threshold: int = 75) -> argparse.Namespace:
    return argparse.Namespace(
        path=path, paths_file=None, threshold=threshold, lang="python"
    )


def test_check_multi_path_fails_if_any_repo_fails(tmp_path: Path, capsys) -> None:
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    _write_requirements(repo_a)
    _write_requirements(repo_b)

    with patch("scori.__main__.compute", return_value=_result("demo", score=90)):
        rc = _cmd_check(_check_ns([str(repo_a), str(repo_b)], threshold=75))
    assert rc == 1
    out = capsys.readouterr().out.replace("\n", "")
    assert str(repo_a) in out
    assert str(repo_b) in out
    assert "FAIL" in out


def test_check_multi_path_passes_when_every_repo_passes(
    tmp_path: Path, capsys
) -> None:
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    _write_requirements(repo_a)
    _write_requirements(repo_b)

    with patch("scori.__main__.compute", return_value=_result("demo", score=5)):
        rc = _cmd_check(_check_ns([str(repo_a), str(repo_b)], threshold=75))
    assert rc == 0


def test_check_single_path_unchanged_output(tmp_path: Path, capsys) -> None:
    _write_requirements(tmp_path)
    with patch("scori.__main__.compute", return_value=_result("demo", score=90)):
        rc = _cmd_check(_check_ns(str(tmp_path), threshold=75))
    assert rc == 1
    out = capsys.readouterr().out
    assert "Repo:" not in out
