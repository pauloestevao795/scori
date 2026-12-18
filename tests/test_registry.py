"""Tests for the ecosystem registry (_registry.py) and the dispatch logic
in __main__.py that was collapsed onto it — previously four near-identical
elif chains (_compute_all, _cmd_friction, _cmd_monitor, scan_all) with no
test coverage of the dispatch itself at all."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from scori._registry import ECOSYSTEMS, load_ecosystem
from scori._types import Dependency


def setup_function(_fn: Any) -> None:
    load_ecosystem.cache_clear()


_EXPECTED_LANGS = {
    "npm", "go", "rust", "java", "dotnet", "ruby", "php",
    "dart", "swift", "elixir", "lua", "github-actions", "docker",
}


def test_ecosystems_cover_all_documented_langs() -> None:
    assert set(ECOSYSTEMS) == _EXPECTED_LANGS


@pytest.mark.parametrize("lang", sorted(_EXPECTED_LANGS))
def test_load_ecosystem_binds_real_functions(lang: str) -> None:
    eco = load_ecosystem(lang)
    assert callable(eco.scan)
    assert callable(eco.compute)
    assert callable(eco.load_transitive_counts)
    assert eco.scan.__name__ == f"scan_{eco.spec.suffix}"
    assert eco.compute.__name__ == f"compute_{eco.spec.suffix}"
    assert (
        eco.load_transitive_counts.__name__
        == f"load_transitive_counts_{eco.spec.suffix}"
    )


def test_load_ecosystem_is_cached() -> None:
    assert load_ecosystem("java") is load_ecosystem("java")


@pytest.mark.parametrize(
    ("lang", "source_file"),
    [
        ("npm", "package.json"),
        ("go", "go.mod"),
        ("rust", "Cargo.toml"),
        ("java", "pom.xml"),
        ("java", "build.gradle"),
        ("java", "build.gradle.kts"),
        ("dotnet", "packages.config"),
        ("ruby", "Gemfile"),
        ("php", "composer.json"),
        ("dart", "pubspec.yaml"),
        ("swift", "Package.swift"),
        ("elixir", "mix.exs"),
    ],
)
def test_matches_source_file_exact(lang: str, source_file: str) -> None:
    assert ECOSYSTEMS[lang].matches_source_file(source_file)


@pytest.mark.parametrize(
    ("lang", "source_file"),
    [
        ("dotnet", "MyProject.csproj"),
        ("dotnet", "src/Foo.csproj"),
        ("lua", "mypackage-1.0-1.rockspec"),
    ],
)
def test_matches_source_file_suffix(lang: str, source_file: str) -> None:
    assert ECOSYSTEMS[lang].matches_source_file(source_file)


def test_matches_source_file_rejects_unrelated_file() -> None:
    assert not ECOSYSTEMS["java"].matches_source_file("package.json")
    assert not ECOSYSTEMS["dotnet"].matches_source_file("requirements.txt")
    assert not ECOSYSTEMS["lua"].matches_source_file("pom.xml")


@pytest.mark.parametrize(
    "source_file",
    [".github/workflows/ci.yml", ".github/workflows/release.yaml"],
)
def test_matches_source_file_contains_github_actions(source_file: str) -> None:
    assert ECOSYSTEMS["github-actions"].matches_source_file(source_file)


def test_matches_source_file_contains_does_not_collide_with_dart() -> None:
    """A generic ".yml"/".yaml" suffix registration for github-actions
    would have collided with Dart's exact-match "pubspec.yaml" — the
    substring match on the workflows directory avoids that."""
    assert not ECOSYSTEMS["github-actions"].matches_source_file("pubspec.yaml")
    assert ECOSYSTEMS["dart"].matches_source_file("pubspec.yaml")


@pytest.mark.parametrize(
    "source_file",
    ["Dockerfile", "Dockerfile.prod", "backend/Dockerfile.dev", "api.dockerfile"],
)
def test_matches_source_file_contains_docker(source_file: str) -> None:
    assert ECOSYSTEMS["docker"].matches_source_file(source_file)


def test_matches_source_file_docker_does_not_collide_with_unrelated_files() -> None:
    assert not ECOSYSTEMS["docker"].matches_source_file("docker-compose.yml")
    assert not ECOSYSTEMS["docker"].matches_source_file("package.json")


def _dep(name: str, source_file: str) -> Dependency:
    return Dependency(name=name, version_spec="", source_file=source_file)


@patch("scori.golang.compute_go")
@patch("scori.npm.compute_npm")
def test_compute_all_auto_routes_by_source_file(
    mock_npm: Any, mock_go: Any, tmp_path: Path
) -> None:
    """--lang auto must route each dependency to the ecosystem matching its
    source_file, exactly like the elif chain it replaced."""
    from scori.__main__ import _compute_all

    sentinel_npm = {"name": "react", "score": 1}
    sentinel_go = {"name": "gin", "score": 2}
    mock_npm.return_value = sentinel_npm
    mock_go.return_value = sentinel_go

    deps = [_dep("react", "package.json"), _dep("gin", "go.mod")]
    results = _compute_all(deps, tmp_path, lang="auto")

    assert sentinel_npm in results
    assert sentinel_go in results
    mock_npm.assert_called_once()
    mock_go.assert_called_once()


@patch("scori.__main__.compute")
def test_compute_all_auto_falls_back_to_python(
    mock_py_compute: Any, tmp_path: Path
) -> None:
    """A dependency whose source_file matches no registered ecosystem (e.g.
    requirements.txt) still falls back to the Python compute() path under
    --lang auto."""
    from scori.__main__ import _compute_all

    sentinel = {"name": "requests", "score": 3}
    mock_py_compute.return_value = sentinel

    deps = [_dep("requests", "requirements.txt")]
    results = _compute_all(deps, tmp_path, lang="auto")

    assert results == [sentinel]
    mock_py_compute.assert_called_once()


@patch("scori.java.compute_java")
def test_compute_all_explicit_lang_uses_matching_ecosystem(
    mock_java: Any, tmp_path: Path
) -> None:
    from scori.__main__ import _compute_all

    sentinel = {"name": "junit:junit", "score": 4}
    mock_java.return_value = sentinel

    deps = [_dep("junit:junit", "pom.xml")]
    results = _compute_all(deps, tmp_path, lang="java")

    assert results == [sentinel]
    mock_java.assert_called_once()


@patch("scori.java.compute_java")
def test_compute_all_explicit_java_forwards_include_prereleases(
    mock_java: Any, tmp_path: Path
) -> None:
    from scori.__main__ import _compute_all

    mock_java.return_value = {"name": "junit:junit", "score": 4}

    deps = [_dep("junit:junit", "pom.xml")]
    _compute_all(deps, tmp_path, lang="java", include_prereleases=True)

    assert mock_java.call_args.kwargs["include_prereleases"] is True


@patch("scori.__main__.compute")
def test_compute_all_python_forwards_docker_image_from_config(
    mock_py_compute: Any, tmp_path: Path
) -> None:
    """.scori.toml's [resolution] docker_image must reach the Python
    compute() path — off by default (None) with no config file."""
    from scori.__main__ import _compute_all

    mock_py_compute.return_value = {"name": "uvicorn", "score": 5}
    (tmp_path / ".scori.toml").write_text(
        '[resolution]\ndocker_image = "myapp:latest"\n'
    )

    deps = [_dep("uvicorn", "requirements.txt")]
    _compute_all(deps, tmp_path, lang="python")

    assert mock_py_compute.call_args.kwargs["docker_image"] == "myapp:latest"


@patch("scori.__main__.compute")
def test_compute_all_auto_forwards_docker_image_from_config(
    mock_py_compute: Any, tmp_path: Path
) -> None:
    from scori.__main__ import _compute_all

    mock_py_compute.return_value = {"name": "uvicorn", "score": 5}
    (tmp_path / ".scori.toml").write_text(
        '[resolution]\ndocker_image = "myapp:latest"\n'
    )

    deps = [_dep("uvicorn", "requirements.txt")]
    _compute_all(deps, tmp_path, lang="auto")

    assert mock_py_compute.call_args.kwargs["docker_image"] == "myapp:latest"


def test_compute_all_python_docker_image_none_without_config(tmp_path: Path) -> None:
    with patch("scori.__main__.compute") as mock_py_compute:
        from scori.__main__ import _compute_all

        mock_py_compute.return_value = {"name": "uvicorn", "score": 5}
        deps = [_dep("uvicorn", "requirements.txt")]
        _compute_all(deps, tmp_path, lang="python")

        assert mock_py_compute.call_args.kwargs["docker_image"] is None


@patch("scori.java.compute_java")
def test_compute_all_auto_forwards_include_prereleases_to_java_only(
    mock_java: Any, tmp_path: Path
) -> None:
    """--include-prereleases is a Java/Maven-only concept, so under --lang
    auto it must reach compute_java but not be passed to other ecosystems
    (which don't accept the kwarg and would raise TypeError)."""
    from scori.__main__ import _compute_all

    mock_java.return_value = {"name": "junit:junit", "score": 4}

    deps = [_dep("junit:junit", "pom.xml")]
    _compute_all(deps, tmp_path, lang="auto", include_prereleases=True)

    assert mock_java.call_args.kwargs["include_prereleases"] is True
