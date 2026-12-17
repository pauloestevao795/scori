"""Dependency graph / blast-radius analysis.

Answers a sharper question than `transitive_affected`'s bare count (every
ecosystem's own `load_transitive_counts_<suffix>()`): not "how many other
locked packages depend on X" but "if I touch package X, which of *my
project's own direct dependencies* actually route through it, and by what
path?" — the "rendered graph" idea from ROADMAP.md's "Other ideas" section.

Only six ecosystems expose a real reverse-dependency graph in their
lockfile, because only six `load_transitive_counts_<suffix>()`
implementations parse one at all (as opposed to unconditionally returning
`{}`): Python (`uv.lock`/`poetry.lock`, via `lockfile._build_dep_graph()`,
reused directly rather than reparsed here), npm (`package-lock.json`'s
`"packages"` map — v2/v3 lockfiles only, same limitation already present
in `load_transitive_counts_npm`), Rust (`Cargo.lock`), Ruby
(`Gemfile.lock`), PHP (`composer.lock`), and Elixir (`mix.lock`). The other
eight ecosystems' lockfiles — or total absence of a lockfile — carry no
dependency graph at all: Go's `go.sum`, Java's `gradle.lockfile`, .NET
(no lockfile parsed), Dart's `pubspec.lock`, Swift's `Package.resolved`,
Lua (no lockfile format exists), GitHub Actions' workflow YAML, and
Docker's `Dockerfile` all say so explicitly in their own
`load_transitive_counts_*` docstrings. `blast_radius()` reports this
honestly via `supported=False` rather than fabricating a graph — the same
principle behind every other partial-coverage signal already shipped
(`scorecard_score` in v2.7.0, `license` in v2.8.0, Docker's `cve_current`
always `(0, 0)` in v2.9.0).

The graph builders below mirror the block/line-walking logic each
ecosystem's own `load_transitive_counts_<suffix>()` already uses to count
reverse deps — the only difference is recording *which* package declared
each edge instead of discarding that identity after incrementing a
counter, since a bare count has nothing to attribute to each direct
dependency individually.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._registry import ECOSYSTEMS, load_ecosystem
from ._types import Dependency
from .elixir import _LOCK_ENTRY_RE, _find_dep_tuples
from .friction import _find_balanced
from .lockfile import _build_dep_graph
from .lockfile import _normalize as _normalize_python
from .php import _is_real_package
from .scanner import scan, scan_all

# Union of every ecosystem's own _SKIP_DIRS — this module only walks
# directory trees to *find* lockfiles, so one shared, slightly broader set
# is simpler than importing five same-named constants under five aliases.
_SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "env", "node_modules", "vendor", "deps",
    "_build", "__pycache__", ".tox", ".nox", "build", "dist", ".eggs",
})


# ---------------------------------------------------------------------------
# per-ecosystem forward dependency graph: {package: {its own dependencies}}
# ---------------------------------------------------------------------------


def _graph_python(project_root: Path) -> dict[str, set[str]]:
    return _build_dep_graph(project_root)


def _graph_npm(project_root: Path) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = {}
    for lock in sorted(project_root.rglob("package-lock.json")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            data: dict[str, Any] = json.loads(lock.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        for path, info in (data.get("packages") or {}).items():
            if not path:
                continue  # "" is the root project itself, not a dependency
            name = path.rsplit("node_modules/", 1)[-1].lower()
            deps = (info.get("dependencies") or {}).keys()
            graph.setdefault(name, set()).update(d.lower() for d in deps)
    return graph


def _graph_rust(project_root: Path) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = {}
    for lock in sorted(project_root.rglob("Cargo.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            data: dict[str, Any] = tomllib.loads(lock.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError):
            continue
        for pkg in data.get("package") or []:
            name = str(pkg.get("name") or "").lower()
            if not name:
                continue
            deps = {
                str(dep_entry).split()[0].lower()
                for dep_entry in pkg.get("dependencies") or []
            }
            graph.setdefault(name, set()).update(deps)
    return graph


def _graph_ruby(project_root: Path) -> dict[str, set[str]]:
    """Mirrors ruby.py's `_parse_gemfile_lock` block-walking exactly, but
    records each gem's own dependency *names* against it instead of just
    incrementing a shared reverse-dep counter."""
    graph: dict[str, set[str]] = {}
    for lock in sorted(project_root.rglob("Gemfile.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            text = lock.read_text(encoding="utf-8")
        except OSError:
            continue
        in_specs = False
        current: str | None = None
        for raw_line in text.splitlines():
            if not raw_line.strip():
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            stripped = raw_line.strip()
            if indent == 0:
                in_specs = False
                current = None
                continue
            if indent == 2 and stripped == "specs:":
                in_specs = True
                current = None
                continue
            if not in_specs:
                continue
            if indent == 4:
                m = re.match(r"^(\S+)\s+\(([^)]*)\)$", stripped)
                if m:
                    current = m.group(1).lower()
                    graph.setdefault(current, set())
                else:
                    current = None
            elif indent >= 6 and current is not None:
                dep_name = stripped.split()[0].lower()
                graph[current].add(dep_name)
    return graph


def _graph_php(project_root: Path) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = {}
    for lock in sorted(project_root.rglob("composer.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            data: dict[str, Any] = json.loads(lock.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        for section in ("packages", "packages-dev"):
            for pkg in data.get(section) or []:
                name = str(pkg.get("name") or "").lower()
                if not name:
                    continue
                deps = {
                    req_name.lower()
                    for req_name in (pkg.get("require") or {})
                    if _is_real_package(req_name)
                }
                graph.setdefault(name, set()).update(deps)
    return graph


def _graph_elixir(project_root: Path) -> dict[str, set[str]]:
    """Mirrors elixir.py's `_parse_mix_lock` block-walking exactly (same
    `_LOCK_ENTRY_RE`/`_find_dep_tuples` helpers), recording dependency
    identities instead of a reverse-dep count."""
    graph: dict[str, set[str]] = {}
    for lock in sorted(project_root.rglob("mix.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            text = lock.read_text(encoding="utf-8")
        except OSError:
            continue
        for m in _LOCK_ENTRY_RE.finditer(text):
            name = m.group(1)
            body = _find_balanced(text, m.end() - 1, "{", "}")
            if body is None or not body.startswith("{:hex,"):
                continue  # git:/path:-sourced deps aren't on Hex.pm
            deps = {
                dep_name
                for dep_name, _dep_body in _find_dep_tuples(body[1:-1])
                if dep_name != name
            }
            graph.setdefault(name, set()).update(deps)
    return graph


_GRAPH_BUILDERS: dict[str, Callable[[Path], dict[str, set[str]]]] = {
    "python": _graph_python,
    "npm": _graph_npm,
    "rust": _graph_rust,
    "ruby": _graph_ruby,
    "php": _graph_php,
    "elixir": _graph_elixir,
}

# Ecosystems with a genuine, verified-in-code dependency graph. Everything
# else in ECOSYSTEMS (go, java, dotnet, dart, swift, lua, github-actions,
# docker) has no graph at all — see module docstring.
SUPPORTED_LANGS: frozenset[str] = frozenset(_GRAPH_BUILDERS)


def _normalizer_for(lang: str) -> Callable[[str], str]:
    if lang == "python":
        return _normalize_python
    return lambda n: n.strip().lower()


def _scan_for(lang: str, project_root: Path) -> list[Dependency]:
    if lang == "auto":
        return scan_all(project_root)
    if lang == "python":
        return scan(project_root)
    if lang in ECOSYSTEMS:
        return load_ecosystem(lang).scan(project_root)
    raise ValueError(f"unknown ecosystem: {lang}")


def _graph_for(lang: str, project_root: Path) -> dict[str, set[str]]:
    if lang == "auto":
        merged: dict[str, set[str]] = {}
        for builder in _GRAPH_BUILDERS.values():
            for name, deps in builder(project_root).items():
                merged.setdefault(name.lower(), set()).update(
                    d.lower() for d in deps
                )
        return merged
    lang_builder = _GRAPH_BUILDERS.get(lang)
    return lang_builder(project_root) if lang_builder is not None else {}


# ---------------------------------------------------------------------------
# reverse BFS: from the target, walk dependents up to the project's own
# direct dependencies, keeping the shortest path to each
# ---------------------------------------------------------------------------


def _reverse_parents(graph: dict[str, set[str]], target: str) -> dict[str, str]:
    """BFS from `target` along reverse edges. Returns {ancestor: next_hop}
    where `next_hop` is the neighbor one step closer to `target` — walking
    ancestor -> next_hop -> ... -> target reconstructs a shortest path.
    `target` is marked visited but never given a `next_hop` of its own, and
    revisiting a node already in `visited` is skipped, so a cycle in a
    malformed or symmetric lockfile graph can't loop forever."""
    reverse: dict[str, set[str]] = {}
    for node, deps in graph.items():
        for dep in deps:
            reverse.setdefault(dep, set()).add(node)

    parents: dict[str, str] = {}
    visited = {target}
    queue: deque[str] = deque([target])
    while queue:
        node = queue.popleft()
        for ancestor in reverse.get(node, ()):
            if ancestor in visited:
                continue
            visited.add(ancestor)
            parents[ancestor] = node
            queue.append(ancestor)
    return parents


def _path_to_target(parents: dict[str, str], start: str, target: str) -> list[str]:
    path = [start]
    node = start
    while node != target:
        node = parents[node]
        path.append(node)
    return path


@dataclass
class AffectedDependency:
    name: str
    # Ordered from the direct dependency to the target, inclusive of both.
    path: list[str] = field(default_factory=list)


@dataclass
class BlastRadiusResult:
    target: str
    lang: str
    # False when this ecosystem has no dependency graph at all (see module
    # docstring) — distinct from `found=False`, which means the graph
    # exists but the target package isn't in it.
    supported: bool
    found: bool
    affected: list[AffectedDependency] = field(default_factory=list)


def blast_radius(package: str, lang: str, project_root: Path) -> BlastRadiusResult:
    """Which of the project's direct dependencies route through `package`,
    and by what path. `lang` must be "auto", "python", or a key in
    SUPPORTED_LANGS to get a real answer — any other registered ecosystem
    (go, java, dotnet, dart, swift, lua, github-actions, docker) always
    comes back `supported=False`."""
    if lang != "auto" and lang != "python" and lang not in ECOSYSTEMS:
        raise ValueError(f"unknown ecosystem: {lang}")

    normalize = (
        _normalizer_for(lang) if lang != "auto" else (lambda n: n.strip().lower())
    )
    target = normalize(package)
    graph = _graph_for(lang, project_root)
    if not graph:
        return BlastRadiusResult(
            target=package, lang=lang, supported=False, found=False
        )

    direct_names = {normalize(d["name"]) for d in _scan_for(lang, project_root)}
    appears_in_graph = target in graph or any(
        target in deps for deps in graph.values()
    )
    if not appears_in_graph and target not in direct_names:
        return BlastRadiusResult(target=package, lang=lang, supported=True, found=False)

    parents = _reverse_parents(graph, target)
    affected: list[AffectedDependency] = []
    if target in direct_names:
        affected.append(AffectedDependency(name=target, path=[target]))
    for name in sorted(direct_names):
        if name == target:
            continue
        if name in parents:
            path = _path_to_target(parents, name, target)
            affected.append(AffectedDependency(name=name, path=path))
    return BlastRadiusResult(
        target=package, lang=lang, supported=True, found=True, affected=affected
    )


# ---------------------------------------------------------------------------
# output formats
# ---------------------------------------------------------------------------


def to_json(result: BlastRadiusResult) -> dict[str, Any]:
    return {
        "target": result.target,
        "lang": result.lang,
        "supported": result.supported,
        "found": result.found,
        "affected": [{"name": a.name, "path": a.path} for a in result.affected],
    }


def to_dot(result: BlastRadiusResult) -> str:
    """Graphviz DOT text for every edge on a shortest path to the target —
    no `graphviz` runtime dependency required, just text a user can pipe
    into their own `dot`/graph viewer, the same no-extra-dependency
    philosophy as every other scori output format."""
    lines = ["digraph blast_radius {", '  rankdir="LR";']
    lines.append(f'  "{result.target}" [style=filled, fillcolor=lightcoral];')
    edges: set[tuple[str, str]] = set()
    for affected in result.affected:
        lines.append(f'  "{affected.name}" [style=filled, fillcolor=lightblue];')
        for a, b in zip(affected.path, affected.path[1:], strict=False):
            edges.add((a, b))
    for a, b in sorted(edges):
        lines.append(f'  "{a}" -> "{b}";')
    lines.append("}")
    return "\n".join(lines)
