"""Dart / Flutter ecosystem adapter for scori (pub.dev).

Thin adapter over the shared friction algorithm:
  - scan_dart()                   discovers dependencies from pubspec.yaml
  - compute_dart()                returns a FrictionResult using the
                                   pub.dev API
  - load_transitive_counts_dart() returns {} (pubspec.lock records only the
                                   flat resolved set, not a dependency graph)

SDK dependencies (`sdk: flutter`) and path/git dependencies are skipped —
they are not published to pub.dev. pub.dev's package endpoint returns every
published version with its publish date in one call, so both "latest
version" and "months outdated" for an arbitrary version are derived from a
single cached response. pubspec.yaml has no changelog/release-notes
integration, so breaking-signal detection is not available for this
ecosystem — breaking_signals is always empty. OSV advisory data uses
ecosystem="Pub".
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
import yaml
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionResult, VersionJump
from .friction import CACHE_DIR, CACHE_TTL_SECONDS, _fetch_osv, _label, _version_jump

_SKIP_DIRS = frozenset({
    ".dart_tool", ".git", "node_modules", ".venv", "build",
    "__pycache__", ".tox", ".nox",
})


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_dart(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from pubspec.yaml files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("pubspec.yaml")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_pubspec_yaml(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except (OSError, yaml.YAMLError):
            continue
    return deps


def _dep_version_spec(spec: Any) -> str | None:
    """Return the version constraint string for a pubspec dependency value,
    or None if it should be skipped (SDK, path, or git dependency)."""
    if isinstance(spec, str):
        return spec
    if isinstance(spec, dict):
        if "sdk" in spec or "path" in spec or "git" in spec:
            return None
        version = spec.get("version")
        return str(version) if version else ""
    return ""


def _from_pubspec_yaml(path: Path) -> list[Dependency]:
    """Parse `dependencies` and `dev_dependencies` from a pubspec.yaml."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        return []

    deps: list[Dependency] = []
    for section in ("dependencies", "dev_dependencies"):
        for name, spec in (data.get(section) or {}).items():
            version_spec = _dep_version_spec(spec)
            if version_spec is None:
                continue
            deps.append(Dependency(
                name=str(name),
                version_spec=version_spec,
                source_file="pubspec.yaml",
            ))
    return deps


# ---------------------------------------------------------------------------
# pubspec.lock parsing — resolved versions
# ---------------------------------------------------------------------------


def _from_pubspec_lock(name: str, root: Path) -> str:
    """Return the resolved version for a package from any pubspec.lock."""
    for lock in sorted(root.rglob("pubspec.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            data = yaml.safe_load(lock.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        if not isinstance(data, dict):
            continue
        packages = data.get("packages") or {}
        entry = packages.get(name)
        if isinstance(entry, dict) and entry.get("version"):
            return str(entry["version"])
    return ""


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_dart(
    name: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from pubspec.lock, or fall back to spec."""
    if project_root is not None:
        v = _from_pubspec_lock(name, project_root)
        if v:
            return v
    clean = re.sub(r"[^0-9.]", "", version_spec.split(" ")[0]) if version_spec else ""
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_dart(project_root: Path) -> dict[str, int]:
    """pubspec.lock records only the flat resolved set, not a reverse
    dependency graph; returns {}."""
    return {}


# ---------------------------------------------------------------------------
# pub.dev API client
# ---------------------------------------------------------------------------


def _dart_cache_path(package: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package)
    return CACHE_DIR / f"dart_{safe}.json"


def _dart_cache_read(package: str) -> dict[str, Any] | None:
    path = _dart_cache_path(package)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _dart_cache_write(package: str, payload: dict[str, Any]) -> None:
    path = _dart_cache_path(package)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_dart(package: str) -> dict[str, Any]:
    """Fetch all published versions (+ publish dates) for a pub.dev
    package, with local cache."""
    cached = _dart_cache_read(package)
    if cached is not None:
        return cached

    entries: list[dict[str, Any]] = []
    try:
        r = requests.get(f"https://pub.dev/api/packages/{package}", timeout=10)
        r.raise_for_status()
        entries = r.json().get("versions") or []
    except (requests.RequestException, ValueError):
        entries = []

    parsed: list[tuple[Version, dict[str, Any]]] = []
    for entry in entries:
        with contextlib.suppress(InvalidVersion):
            parsed.append((Version(str(entry.get("version") or "")), entry))

    stable = [p for p in parsed if not p[0].is_prerelease]
    pool = stable or parsed
    latest_version = (
        max(pool, key=lambda x: x[0])[1].get("version", "0.0.0") if pool else "0.0.0"
    )

    published_by_version = {
        str(entry.get("version")): str(entry.get("published") or "")
        for entry in entries
    }
    retracted_by_version = {
        str(entry.get("version")): bool(entry.get("retracted", False))
        for entry in entries
    }

    payload: dict[str, Any] = {
        "package": package,
        "latest_version": str(latest_version or "0.0.0"),
        "published_by_version": published_by_version,
        "retracted_by_version": retracted_by_version,
    }
    _dart_cache_write(package, payload)
    return payload


def _dart_license_cache_path(package: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package)
    return CACHE_DIR / f"dart_license_{safe}.json"


def _dart_license_cache_read(package: str) -> dict[str, Any] | None:
    path = _dart_license_cache_path(package)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _dart_license_cache_write(package: str, payload: dict[str, Any]) -> None:
    path = _dart_license_cache_path(package)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


_DART_LICENSE_TAG_RE = re.compile(r"^license:(.+)$")


def _fetch_dart_license(package: str) -> str | None:
    """pub.dev's package metadata endpoint carries no license field at all
    (confirmed live), but its separate /score endpoint runs its own license
    detector over the package's LICENSE file and exposes the result as a
    `license:<spdx-id-lowercase>` entry in its `tags` array — the only
    place pub.dev actually surfaces this. A package pub.dev's scorer
    hasn't analyzed yet (or that has no LICENSE file) has no such tag."""
    cached = _dart_license_cache_read(package)
    if cached is not None:
        cached_id = cached.get("license_id")
        return str(cached_id) if cached_id else None

    license_id: str | None = None
    try:
        r = requests.get(f"https://pub.dev/api/packages/{package}/score", timeout=10)
        if r.ok:
            for tag in r.json().get("tags") or []:
                m = _DART_LICENSE_TAG_RE.match(str(tag))
                if m:
                    license_id = m.group(1).strip().upper() or None
                    break
    except (requests.RequestException, ValueError):
        return None
    _dart_license_cache_write(package, {"license_id": license_id})
    return license_id


def _dart_months_outdated(published: str) -> float:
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


def compute_dart(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a pub.dev dependency."""
    data = _fetch_dart(dep["name"])
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_dart(dep["name"], dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    published_by_version: dict[str, str] = data.get("published_by_version") or {}
    months = (
        _dart_months_outdated(published_by_version.get(current, ""))
        if current != "0.0.0"
        else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="Pub"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(dep["name"], latest, ecosystem="Pub")

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    retracted_by_version: dict[str, bool] = data.get("retracted_by_version") or {}
    yanked = current != "0.0.0" and retracted_by_version.get(current, False)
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
        license=_fetch_dart_license(dep["name"]),
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )
