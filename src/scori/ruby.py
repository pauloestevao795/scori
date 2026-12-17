"""Ruby ecosystem adapter for scori (RubyGems).

Thin adapter over the shared friction algorithm:
  - scan_ruby()                   discovers dependencies from Gemfile files
  - compute_ruby()                returns a FrictionResult using the
                                   rubygems.org API
  - load_transitive_counts_ruby() counts reverse deps from Gemfile.lock

The rubygems.org versions endpoint returns every published version with its
publish date in one call, so both "latest version" and "months outdated"
for an arbitrary version are derived from a single cached response.
Gemfile has no changelog/release-notes integration, so breaking-signal
detection is not available for this ecosystem — breaking_signals is always
empty. OSV advisory data uses ecosystem="RubyGems".
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import requests
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionResult, VersionJump
from .friction import CACHE_DIR, CACHE_TTL_SECONDS, _fetch_osv, _label, _version_jump

_SKIP_DIRS = frozenset({
    "vendor", ".git", "node_modules", ".venv", "dist", "build",
    "__pycache__", ".tox", ".nox", ".bundle",
})

_GEM_LINE_RE = re.compile(
    r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?(.*)$"""
)


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_ruby(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from Gemfile files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("Gemfile")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_gemfile(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except OSError:
            continue
    return deps


def _from_gemfile(path: Path) -> list[Dependency]:
    """Parse `gem 'name', 'constraint'` declarations from a Gemfile.

    Gems sourced from `git:`, `path:`, or `github:` are skipped — they are
    not published to rubygems.org.
    """
    deps: list[Dependency] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("#"):
            continue
        m = _GEM_LINE_RE.match(line)
        if not m:
            continue
        name, version_spec, rest = m.group(1), m.group(2) or "", m.group(3)
        if re.search(r"\b(?:git|path|github)\s*:", rest):
            continue
        deps.append(
            Dependency(name=name, version_spec=version_spec, source_file="Gemfile")
        )
    return deps


# ---------------------------------------------------------------------------
# Gemfile.lock parsing — resolved versions + reverse dependency counts
# ---------------------------------------------------------------------------


def _parse_gemfile_lock(text: str) -> tuple[dict[str, str], dict[str, int]]:
    """Return (resolved_versions, transitive_counts) from Gemfile.lock text.

    Walks the `specs:` block of each `GEM` source: lines indented 4 spaces
    are resolved gems ("name (version)"), lines indented 6+ spaces under
    them are that gem's own dependencies — counted as reverse deps.
    """
    versions: dict[str, str] = {}
    reverse_deps: dict[str, int] = {}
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
                name, version = m.group(1).lower(), m.group(2)
                versions.setdefault(name, version)
                current = name
            else:
                current = None
        elif indent >= 6 and current is not None:
            dep_name = stripped.split()[0].lower()
            reverse_deps[dep_name] = reverse_deps.get(dep_name, 0) + 1

    return versions, reverse_deps


def _from_gemfile_lock(name: str, root: Path) -> str:
    """Return the resolved version for a gem from any Gemfile.lock under root."""
    key = name.lower()
    for lock in sorted(root.rglob("Gemfile.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            versions, _ = _parse_gemfile_lock(lock.read_text(encoding="utf-8"))
        except OSError:
            continue
        if key in versions:
            return versions[key]
    return ""


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_ruby(
    name: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from Gemfile.lock, or fall back to spec."""
    if project_root is not None:
        v = _from_gemfile_lock(name, project_root)
        if v:
            return v
    clean = re.sub(r"[^0-9.]", "", version_spec.split(",")[0]) if version_spec else ""
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_ruby(project_root: Path) -> dict[str, int]:
    """Count, per gem, how many other resolved specs in Gemfile.lock depend
    on it."""
    counts: dict[str, int] = {}
    for lock in sorted(project_root.rglob("Gemfile.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            _, reverse_deps = _parse_gemfile_lock(lock.read_text(encoding="utf-8"))
        except OSError:
            continue
        for name, count in reverse_deps.items():
            counts[name] = counts.get(name, 0) + count
    return counts


# ---------------------------------------------------------------------------
# rubygems.org API client
# ---------------------------------------------------------------------------


def _ruby_cache_path(gem_name: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", gem_name)
    return CACHE_DIR / f"ruby_{safe}.json"


def _ruby_cache_read(gem_name: str) -> dict[str, Any] | None:
    path = _ruby_cache_path(gem_name)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _ruby_cache_write(gem_name: str, payload: dict[str, Any]) -> None:
    path = _ruby_cache_path(gem_name)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_ruby(gem_name: str) -> dict[str, Any]:
    """Fetch all published versions (+ publish dates) for a gem, with cache."""
    cached = _ruby_cache_read(gem_name)
    if cached is not None:
        return cached

    entries: list[dict[str, Any]] = []
    try:
        r = requests.get(
            f"https://rubygems.org/api/v1/versions/{gem_name}.json", timeout=10
        )
        r.raise_for_status()
        entries = r.json() or []
    except (requests.RequestException, ValueError):
        entries = []

    parsed: list[tuple[Version, dict[str, Any]]] = []
    for entry in entries:
        with contextlib.suppress(InvalidVersion):
            parsed.append((Version(str(entry.get("number") or "")), entry))

    stable = [p for p in parsed if not p[0].is_prerelease]
    pool = stable or parsed
    latest_version = (
        max(pool, key=lambda x: x[0])[1].get("number", "0.0.0") if pool else "0.0.0"
    )

    created_by_version = {
        str(entry.get("number")): str(entry.get("created_at") or "")
        for entry in entries
    }
    licenses_by_version = {
        str(entry.get("number")): ", ".join(entry["licenses"])
        for entry in entries
        if isinstance(entry.get("licenses"), list) and entry["licenses"]
    }

    payload: dict[str, Any] = {
        "gem": gem_name,
        "latest_version": str(latest_version or "0.0.0"),
        "created_by_version": created_by_version,
        "licenses_by_version": licenses_by_version,
    }
    _ruby_cache_write(gem_name, payload)
    return payload


def _ruby_months_outdated(created_at: str) -> float:
    if not created_at:
        return 0.0
    try:
        ts = datetime.fromisoformat(created_at.rstrip("Z")).replace(tzinfo=UTC)
        return max(0.0, (datetime.now(UTC) - ts).days / 30.44)
    except (ValueError, TypeError):
        return 0.0


_ruby_yanked_cache: dict[tuple[str, str], bool] = {}


def _ruby_is_yanked(
    gem_name: str, version: str, created_by_version: dict[str, str]
) -> bool:
    """Whether `version` was yanked from RubyGems.

    The bulk versions-list endpoint (`_fetch_ruby`) simply omits yanked
    versions rather than flagging them, so a version missing from it is
    ambiguous (yanked, or just never published under that exact string).
    Only then fall back to the per-version v2 endpoint, which has a real
    `yanked` field, keeping this extra request rare in practice.
    """
    if version in created_by_version:
        return False
    key = (gem_name.lower(), version)
    if key in _ruby_yanked_cache:
        return _ruby_yanked_cache[key]
    yanked = False
    try:
        r = requests.get(
            f"https://rubygems.org/api/v2/rubygems/{gem_name}/versions/{version}.json",
            timeout=5,
        )
        if r.ok:
            yanked = bool(r.json().get("yanked"))
    except (requests.RequestException, ValueError):
        pass
    _ruby_yanked_cache[key] = yanked
    return yanked


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------


def compute_ruby(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a RubyGems dependency."""
    data = _fetch_ruby(dep["name"])
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_ruby(dep["name"], dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    created_by_version: dict[str, str] = data.get("created_by_version") or {}
    months = (
        _ruby_months_outdated(created_by_version.get(current, ""))
        if current != "0.0.0"
        else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="RubyGems"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(
        dep["name"], latest, ecosystem="RubyGems"
    )

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    yanked = current != "0.0.0" and _ruby_is_yanked(
        dep["name"], current, created_by_version
    )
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
        license=(data.get("licenses_by_version") or {}).get(current),
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )
