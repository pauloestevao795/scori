"""Lua ecosystem adapter for scori (LuaRocks).

Thin adapter over the shared friction algorithm:
  - scan_lua()                   discovers dependencies from *.rockspec files
  - compute_lua()                returns a FrictionResult using the LuaRocks
                                  root manifest for latest-version data
  - load_transitive_counts_lua() returns {} (LuaRocks has no lockfile —
                                  dependencies resolve directly from rockspecs
                                  at install time, exposing no dependency
                                  graph to parse)

A `.rockspec` file is itself Lua source (a flat table of top-level
assignments), so its `dependencies = {...}` table is isolated with a
balanced-brace scan, then every quoted string inside it (`"name constraint"`
or just `"name"`) is split into a package name and a version constraint.
The pseudo-dependency `"lua"` (the interpreter itself) is skipped, the same
way other adapters skip platform requirements.

LuaRocks has no per-package JSON API; instead it publishes one aggregated
root manifest (https://luarocks.org/manifest, a ~5 MB Lua table literal)
listing every published package and version across all publishers. It's
fetched and parsed once per cache window (same 1-hour TTL as every other
registry call in this project) with a small depth-tracking scanner — not a
full Lua parser, just enough to walk the manifest's two levels of nested
`{...}` tables (package name -> version -> arch list) and pull out the
`["key"] = {` / `key = {` identifiers at each depth.

Known limitations (documented, not fixed): the manifest has no publish
dates, so "months outdated" is always 0. OSV has no Lua/LuaRocks ecosystem
at all (verified live — the query API rejects both "Lua" and "LuaRocks" as
invalid ecosystem names), so CVE fields are always (0, 0) once a version
resolves, never a real lookup. Each published version string carries a
LuaRocks-specific `-N` rockspec-revision suffix (e.g. "1.2-1") that isn't
valid PEP 440 and is stripped before comparison. The aggregated root
manifest carries no per-rock license data either, so `license` is always
None — same honesty principle as the other two gaps above.
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from pathlib import Path
from typing import Any, cast

import requests
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionResult, VersionJump
from .friction import (
    CACHE_DIR,
    CACHE_TTL_SECONDS,
    _find_balanced,
    _label,
    _version_jump,
)

_SKIP_DIRS = frozenset({
    "lua_modules", ".luarocks", ".git", "node_modules", ".venv", "dist",
    "build", "__pycache__", ".tox", ".nox",
})

_DEP_STRING_RE = re.compile(r'["\']([^"\']+)["\']')
_DEPS_BLOCK_RE = re.compile(r"\bdependencies\s*=\s*\{")
_REVISION_SUFFIX_RE = re.compile(r"-(\d+)$")


def _parse_dep_string(s: str) -> tuple[str, str] | None:
    """Split a rockspec dependency string into (name, version_constraint)."""
    cleaned = s.strip()
    if not cleaned:
        return None
    parts = cleaned.split(None, 1)
    name = parts[0]
    constraint = parts[1].strip() if len(parts) > 1 else ""
    return name, constraint


# ---------------------------------------------------------------------------
# .rockspec scanner
# ---------------------------------------------------------------------------


def _extract_dependencies_block(text: str) -> str:
    """Return the `{...}` body of the rockspec's `dependencies` table."""
    m = _DEPS_BLOCK_RE.search(text)
    if not m:
        return ""
    brace_start = m.end() - 1
    return _find_balanced(text, brace_start, "{", "}") or ""


def scan_lua(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from *.rockspec files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("*.rockspec")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_rockspec(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except OSError:
            continue
    return deps


def _from_rockspec(path: Path) -> list[Dependency]:
    """Parse the quoted dependency strings inside a rockspec's `dependencies`
    table, skipping the `lua` interpreter pseudo-dependency."""
    text = path.read_text(encoding="utf-8")
    block = _extract_dependencies_block(text)
    deps: list[Dependency] = []
    for m in _DEP_STRING_RE.finditer(block):
        parsed = _parse_dep_string(m.group(1))
        if parsed is None:
            continue
        name, constraint = parsed
        if name.lower() == "lua":
            continue
        deps.append(Dependency(
            name=name, version_spec=constraint, source_file=path.name
        ))
    return deps


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_lua(version_spec: str) -> str:
    """LuaRocks has no lockfile; the installed version can only be guessed
    from the manifest's own version constraint string."""
    clean = re.sub(r"[^0-9.]", "", version_spec) if version_spec else ""
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_lua(project_root: Path) -> dict[str, int]:
    """LuaRocks resolves dependencies directly from rockspecs at install
    time; there is no lockfile graph to parse, so this always returns {}."""
    return {}


# ---------------------------------------------------------------------------
# LuaRocks root manifest client
# ---------------------------------------------------------------------------

_KEY_RE = re.compile(r'(?:\["([^"]+)"\]|([A-Za-z_][A-Za-z0-9_]*))\s*=\s*\{')


def _parse_lua_manifest(text: str) -> dict[str, list[str]]:
    """Return {package_name: [version, ...]} from the root manifest's
    `repository = {...}` Lua table literal.

    Not a general Lua parser — just enough depth tracking to tell apart the
    manifest's two levels of nested tables (package name, then version)."""
    m = re.search(r"\brepository\s*=\s*\{", text)
    if not m:
        return {}
    body = _find_balanced(text, m.end() - 1, "{", "}")
    if body is None:
        return {}

    result: dict[str, list[str]] = {}
    depth = 0
    i = 0
    n = len(body)
    current_pkg: str | None = None
    while i < n:
        ch = body[i]
        if ch == "{":
            depth += 1
            i += 1
            continue
        if ch == "}":
            depth -= 1
            i += 1
            continue
        if depth in (1, 2):
            km = _KEY_RE.match(body, i)
            if km:
                key = km.group(1) or km.group(2)
                if depth == 1:
                    current_pkg = key
                    result.setdefault(current_pkg, [])
                elif depth == 2 and current_pkg is not None:
                    result[current_pkg].append(key)
                i = km.end() - 1
                continue
        i += 1
    return result


def _lua_base_version(version: str) -> str:
    """Strip the LuaRocks `-N` rockspec-revision suffix, e.g. "1.2-1" -> "1.2"."""
    return _REVISION_SUFFIX_RE.sub("", version)


_MANIFEST_CACHE_NAME = "lua_manifest.json"


def _lua_manifest_cache_path() -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / _MANIFEST_CACHE_NAME


def _lua_manifest_cache_read() -> dict[str, list[str]] | None:
    path = _lua_manifest_cache_path()
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, list[str]], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _lua_manifest_cache_write(manifest: dict[str, list[str]]) -> None:
    path = _lua_manifest_cache_path()
    path.write_text(json.dumps(manifest), encoding="utf-8")
    path.chmod(0o600)


_MAX_LUA_MANIFEST_BYTES = 50 * 1024 * 1024  # guards against an oversized response


def _fetch_lua_manifest() -> dict[str, list[str]]:
    """Fetch + parse the LuaRocks root manifest, with a local 1-hour cache
    (same TTL as every other registry call in this project)."""
    cached = _lua_manifest_cache_read()
    if cached is not None:
        return cached

    manifest: dict[str, list[str]] = {}
    with contextlib.suppress(requests.RequestException):
        r = requests.get("https://luarocks.org/manifest", timeout=30, stream=True)
        if r.ok:
            chunks: list[bytes] = []
            total = 0
            for chunk in r.iter_content(chunk_size=65536):
                total += len(chunk)
                if total > _MAX_LUA_MANIFEST_BYTES:
                    chunks = []
                    break
                chunks.append(chunk)
            if chunks:
                text = b"".join(chunks).decode("utf-8", errors="replace")
                manifest = _parse_lua_manifest(text)

    _lua_manifest_cache_write(manifest)
    return manifest


def _fetch_lua(package: str) -> dict[str, Any]:
    """Return {"package", "latest_version"} for a LuaRocks package, resolved
    from the cached root manifest."""
    manifest = _fetch_lua_manifest()
    versions = manifest.get(package, [])

    parsed: list[tuple[Version, str]] = []
    for v in versions:
        with contextlib.suppress(InvalidVersion):
            parsed.append((Version(_lua_base_version(v)), v))

    latest_version = "0.0.0"
    if parsed:
        latest_version = _lua_base_version(max(parsed, key=lambda x: x[0])[1])

    return {"package": package, "latest_version": latest_version}


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------


def compute_lua(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a LuaRocks dependency.

    No publish-date data is available, so "months outdated" is always 0.
    OSV has no Lua/LuaRocks ecosystem, so CVE fields are always (0, 0) once
    a version resolves — never a real vulnerability lookup.
    """
    data = _fetch_lua(dep["name"])
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_lua(dep["version_spec"])

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    cve_current = -1 if current == "0.0.0" else 0

    score = min(100, jump_pts + transitive_pts)
    if latest == "0.0.0":
        score = 0
    label, recommendation = _label(score, latest_resolved=latest != "0.0.0")

    return FrictionResult(
        name=dep["name"],
        current_version=current,
        latest_version=latest,
        score=score,
        label=label,
        version_jump=jump,
        breaking_signals=[],
        transitive_affected=transitive_affected,
        months_outdated=0.0,
        yanked=False,
        recommendation=recommendation,
        cve_current=cve_current,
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
