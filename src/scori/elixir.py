"""Elixir ecosystem adapter for scori (Hex.pm / Mix).

Thin adapter over the shared friction algorithm:
  - scan_elixir()                   discovers dependencies from mix.exs
  - compute_elixir()                returns a FrictionResult using the
                                     Hex.pm package API
  - load_transitive_counts_elixir() counts reverse deps from mix.lock

mix.exs is executable Elixir source, not a declarative format, so the
`deps do [...] end` function body is isolated first (balanced-bracket scan
from the first `[` after the function head to its matching `]`), then each
`{:name, "version_req", opts}` tuple inside it is extracted with a balanced-
brace scanner — this mirrors the Swift adapter's approach to Package.swift.
Dependencies sourced via `path:`/`git:`/`github:`/`in_umbrella:` aren't
published to Hex.pm and are skipped.

mix.lock is an Elixir term (not JSON): a map literal from package name to
a `{:hex, :name, "version", "checksum", managers, deps, "repo", "checksum"}`
tuple. It's parsed the same way — balanced-brace extraction per entry — and
exposes a real dependency graph via each entry's own `deps` list, so
`load_transitive_counts_elixir()` returns real reverse-dependency counts
(unlike Java/.NET/Dart/Swift, whose lockfiles don't expose one).

Unlike PHP's "partial" Packagist coverage, OSV has full `Hex` ecosystem
coverage (confirmed via a live query against a known phoenix CVE) — contrary
to this project's original assumption that Elixir would have "no OSV
coverage" (see ROADMAP.md). Hex.pm's `retirements` field also gives us a
real yanked/retired signal, which no other newly-added ecosystem adapter in
this project currently implements (they all hardcode `yanked=False`).
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

import requests

from ._types import Dependency, FrictionResult, VersionJump
from .friction import (
    CACHE_DIR,
    CACHE_TTL_SECONDS,
    _fetch_osv,
    _find_balanced,
    _label,
    _version_jump,
)

_SKIP_DIRS = frozenset({
    "_build", "deps", ".git", "node_modules", ".venv", "dist", "build",
    "__pycache__", ".tox", ".nox",
})

_DEP_TUPLE_START_RE = re.compile(r"\{\s*:([A-Za-z_][A-Za-z0-9_]*)\s*,")
_UNRESOLVABLE_OPTS_RE = re.compile(r"\b(?:path|git|github|in_umbrella)\s*:")
_DEPS_FUNC_RE = re.compile(r"def(?:p)?\s+deps\s*(?:\([^)]*\))?\s*do\b")


def _find_dep_tuples(text: str) -> list[tuple[str, str]]:
    """Return (name, tuple_body) for each `{:name, ...}` tuple in text."""
    results: list[tuple[str, str]] = []
    for m in _DEP_TUPLE_START_RE.finditer(text):
        body = _find_balanced(text, m.start(), "{", "}")
        if body is not None:
            results.append((m.group(1), body))
    return results


def _extract_version_spec_elixir(body: str) -> str:
    """Return the version requirement string, or "" if the dep isn't a
    resolvable Hex.pm package (path:/git:/github:/in_umbrella: sourced)."""
    if _UNRESOLVABLE_OPTS_RE.search(body):
        return ""
    m = re.search(r'"([^"]+)"', body)
    return m.group(1) if m else ""


# ---------------------------------------------------------------------------
# mix.exs scanner
# ---------------------------------------------------------------------------


def _extract_deps_block(text: str) -> str:
    """Return the `[...]` list body of the `defp deps do [...] end` function."""
    m = _DEPS_FUNC_RE.search(text)
    if not m:
        return ""
    bracket_start = text.find("[", m.end())
    if bracket_start == -1:
        return ""
    return _find_balanced(text, bracket_start, "[", "]") or ""


def scan_elixir(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from mix.exs files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("mix.exs")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_mix_exs(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except OSError:
            continue
    return deps


def _from_mix_exs(path: Path) -> list[Dependency]:
    """Parse the `{:name, "version_req", opts}` tuples inside `deps do...end`."""
    text = path.read_text(encoding="utf-8")
    block = _extract_deps_block(text)
    deps: list[Dependency] = []
    for name, body in _find_dep_tuples(block):
        version_spec = _extract_version_spec_elixir(body)
        if not version_spec:
            continue
        deps.append(Dependency(
            name=name, version_spec=version_spec, source_file="mix.exs"
        ))
    return deps


# ---------------------------------------------------------------------------
# mix.lock parsing — resolved versions + reverse dependency counts
# ---------------------------------------------------------------------------

_LOCK_ENTRY_RE = re.compile(r'"([A-Za-z0-9_]+)":\s*\{')


def _parse_mix_lock(text: str) -> tuple[dict[str, str], dict[str, int]]:
    """Return (resolved_versions, transitive_counts) from mix.lock."""
    versions: dict[str, str] = {}
    reverse_deps: dict[str, int] = {}

    for m in _LOCK_ENTRY_RE.finditer(text):
        name = m.group(1)
        body = _find_balanced(text, m.end() - 1, "{", "}")
        if body is None or not body.startswith("{:hex,"):
            continue  # git:/path:-sourced locked deps aren't on Hex.pm

        vm = re.search(r'"([^"]+)"', body)
        if vm:
            versions[name] = vm.group(1)

        for dep_name, _dep_body in _find_dep_tuples(body[1:-1]):
            if dep_name == name:
                continue
            reverse_deps[dep_name] = reverse_deps.get(dep_name, 0) + 1

    return versions, reverse_deps


def _from_mix_lock(name: str, root: Path) -> str:
    """Return the resolved version for a package from any mix.lock."""
    key = name.lower()
    for lock in sorted(root.rglob("mix.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            versions, _ = _parse_mix_lock(lock.read_text(encoding="utf-8"))
        except OSError:
            continue
        if key in versions:
            return versions[key]
    return ""


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_elixir(
    name: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from mix.lock, or fall back to spec."""
    if project_root is not None:
        v = _from_mix_lock(name, project_root)
        if v:
            return v
    first_clause = re.split(r"\s+and\s+", version_spec)[0] if version_spec else ""
    clean = re.sub(r"[^0-9.]", "", first_clause)
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_elixir(project_root: Path) -> dict[str, int]:
    """Count, per package, how many other locked packages require it."""
    counts: dict[str, int] = {}
    for lock in sorted(project_root.rglob("mix.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            _, reverse_deps = _parse_mix_lock(lock.read_text(encoding="utf-8"))
        except OSError:
            continue
        for name, count in reverse_deps.items():
            counts[name] = counts.get(name, 0) + count
    return counts


# ---------------------------------------------------------------------------
# Hex.pm API client
# ---------------------------------------------------------------------------


def _elixir_cache_path(package: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package)
    return CACHE_DIR / f"elixir_{safe}.json"


def _elixir_cache_read(package: str) -> dict[str, Any] | None:
    path = _elixir_cache_path(package)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _elixir_cache_write(package: str, payload: dict[str, Any]) -> None:
    path = _elixir_cache_path(package)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_elixir(package: str) -> dict[str, Any]:
    """Fetch latest-version + retirement metadata for a Hex.pm package, with
    local cache."""
    cached = _elixir_cache_read(package)
    if cached is not None:
        return cached

    data: dict[str, Any] = {}
    with contextlib.suppress(requests.RequestException, ValueError):
        r = requests.get(
            f"https://hex.pm/api/packages/{quote(package, safe='')}", timeout=10
        )
        if r.ok:
            data = r.json()

    latest_version = str(
        data.get("latest_stable_version") or data.get("latest_version") or "0.0.0"
    )
    published_by_version = {
        str(rel.get("version")): str(rel.get("inserted_at") or "")
        for rel in (data.get("releases") or [])
    }
    retired_versions = sorted((data.get("retirements") or {}).keys())
    meta_licenses = (data.get("meta") or {}).get("licenses") or []
    license_str = ", ".join(meta_licenses) if meta_licenses else None

    payload: dict[str, Any] = {
        "package": package,
        "latest_version": latest_version,
        "published_by_version": published_by_version,
        "retired_versions": retired_versions,
        "license": license_str,
    }
    _elixir_cache_write(package, payload)
    return payload


def _elixir_months_outdated(published: str) -> float:
    if not published:
        return 0.0
    try:
        ts = datetime.fromisoformat(published.rstrip("Z")).replace(tzinfo=UTC)
        return max(0.0, (datetime.now(UTC) - ts).days / 30.44)
    except (ValueError, TypeError):
        return 0.0


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------


def compute_elixir(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a Hex.pm (Elixir/Erlang) dependency."""
    data = _fetch_elixir(dep["name"])
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_elixir(dep["name"], dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    published_by_version: dict[str, str] = data.get("published_by_version") or {}
    months = (
        _elixir_months_outdated(published_by_version.get(current, ""))
        if current != "0.0.0"
        else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="Hex"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(dep["name"], latest, ecosystem="Hex")

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    retired_versions = set(data.get("retired_versions") or [])
    yanked = current in retired_versions
    yanked_pts = 5 if yanked else 0

    score = min(100, jump_pts + transitive_pts + months_pts + cve_pts + yanked_pts)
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
        months_outdated=months,
        yanked=yanked,
        recommendation=recommendation,
        cve_current=cve_current_total,
        cve_latest=cve_latest_total,
        cwe_ids=cwe_ids,
        scorecard_score=None,
        license=data.get("license"),
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )
