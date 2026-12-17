import argparse
import json
from pathlib import Path

from scori.__main__ import _cmd_graph
from scori.depgraph import (
    AffectedDependency,
    BlastRadiusResult,
    _reverse_parents,
    blast_radius,
    to_dot,
    to_json,
)

_CARGO_LOCK = """\
[[package]]
name = "myapp"
version = "0.1.0"
dependencies = [
 "left",
 "right",
]

[[package]]
name = "left"
version = "1.0.0"
dependencies = [
 "middle",
]

[[package]]
name = "middle"
version = "1.0.0"
dependencies = [
 "target-crate",
]

[[package]]
name = "right"
version = "1.0.0"

[[package]]
name = "target-crate"
version = "1.0.0"
"""

_CARGO_TOML = """\
[package]
name = "myapp"
version = "0.1.0"

[dependencies]
left = "1.0"
right = "1.0"
"""


def _graph_ns(
    package: str, path: str, fmt: str = "table", lang: str = "auto"
) -> argparse.Namespace:
    return argparse.Namespace(package=package, path=path, format=fmt, lang=lang)


# ---------------------------------------------------------------------------
# reverse BFS on a small synthetic graph
# ---------------------------------------------------------------------------


def test_reverse_parents_finds_shortest_path_and_skips_unrelated() -> None:
    # direct deps: A, B. A -> C -> target. B is unrelated.
    graph = {
        "a": {"c"},
        "b": {"unrelated"},
        "c": {"target"},
        "unrelated": set(),
        "target": set(),
    }
    parents = _reverse_parents(graph, "target")
    assert parents["c"] == "target"
    assert parents["a"] == "c"
    assert "b" not in parents
    assert "unrelated" not in parents


def test_reverse_parents_is_cycle_safe() -> None:
    # a <-> target form a cycle; must not infinite-loop.
    graph = {"a": {"target"}, "target": {"a"}}
    parents = _reverse_parents(graph, "target")
    assert parents == {"a": "target"}


# ---------------------------------------------------------------------------
# end-to-end: Rust (Cargo.lock graph + Cargo.toml direct deps)
# ---------------------------------------------------------------------------


def test_blast_radius_rust_end_to_end(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(_CARGO_TOML, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(_CARGO_LOCK, encoding="utf-8")

    result = blast_radius("target-crate", "rust", tmp_path)
    assert result.supported is True
    assert result.found is True
    names = {a.name for a in result.affected}
    assert names == {"left"}
    (affected,) = result.affected
    assert affected.path == ["left", "middle", "target-crate"]


def test_blast_radius_rust_not_found(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(_CARGO_TOML, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(_CARGO_LOCK, encoding="utf-8")

    result = blast_radius("does-not-exist", "rust", tmp_path)
    assert result.supported is True
    assert result.found is False
    assert result.affected == []


# ---------------------------------------------------------------------------
# ecosystem with no dependency graph at all
# ---------------------------------------------------------------------------


def test_blast_radius_unsupported_ecosystem_is_honest(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n",
        encoding="utf-8",
    )
    result = blast_radius("anything", "go", tmp_path)
    assert result.supported is False
    assert result.found is False


# ---------------------------------------------------------------------------
# output formats
# ---------------------------------------------------------------------------


def test_to_json_shape() -> None:
    result = BlastRadiusResult(
        target="target-crate",
        lang="rust",
        supported=True,
        found=True,
        affected=[
            AffectedDependency(name="left", path=["left", "middle", "target-crate"])
        ],
    )
    data = to_json(result)
    assert data == {
        "target": "target-crate",
        "lang": "rust",
        "supported": True,
        "found": True,
        "affected": [{"name": "left", "path": ["left", "middle", "target-crate"]}],
    }


def test_to_dot_contains_edges_and_target_node() -> None:
    result = BlastRadiusResult(
        target="target-crate",
        lang="rust",
        supported=True,
        found=True,
        affected=[
            AffectedDependency(name="left", path=["left", "middle", "target-crate"])
        ],
    )
    dot = to_dot(result)
    assert dot.startswith("digraph blast_radius {")
    assert '"left" -> "middle"' in dot
    assert '"middle" -> "target-crate"' in dot
    assert '"target-crate" [style=filled, fillcolor=lightcoral];' in dot


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------


def test_cmd_graph_table_output(tmp_path: Path, capsys) -> None:
    (tmp_path / "Cargo.toml").write_text(_CARGO_TOML, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(_CARGO_LOCK, encoding="utf-8")

    rc = _cmd_graph(_graph_ns("target-crate", str(tmp_path), lang="rust"))
    out = capsys.readouterr().out
    assert rc == 0
    assert "left" in out
    assert "middle" in out


def test_cmd_graph_json_output(tmp_path: Path, capsys) -> None:
    (tmp_path / "Cargo.toml").write_text(_CARGO_TOML, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(_CARGO_LOCK, encoding="utf-8")

    rc = _cmd_graph(_graph_ns("target-crate", str(tmp_path), fmt="json", lang="rust"))
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    assert data["target"] == "target-crate"
    assert data["affected"][0]["name"] == "left"


def test_cmd_graph_dot_output(tmp_path: Path, capsys) -> None:
    (tmp_path / "Cargo.toml").write_text(_CARGO_TOML, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(_CARGO_LOCK, encoding="utf-8")

    rc = _cmd_graph(_graph_ns("target-crate", str(tmp_path), fmt="dot", lang="rust"))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("digraph blast_radius {")


def test_cmd_graph_unsupported_ecosystem_reports_honest_message(
    tmp_path: Path, capsys
) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n",
        encoding="utf-8",
    )
    rc = _cmd_graph(_graph_ns("dep", str(tmp_path), lang="go"))
    out = capsys.readouterr().out
    assert rc == 1
    assert "No dependency graph available" in out


def test_cmd_graph_package_not_found(tmp_path: Path, capsys) -> None:
    (tmp_path / "Cargo.toml").write_text(_CARGO_TOML, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(_CARGO_LOCK, encoding="utf-8")

    rc = _cmd_graph(_graph_ns("does-not-exist", str(tmp_path), lang="rust"))
    out = capsys.readouterr().out
    assert rc == 1
    assert "not found" in out
