"""PHP ecosystem adapter for scori (Packagist / Composer).

Thin adapter over the shared friction algorithm:
  - scan_php()                   discovers dependencies from composer.json
  - compute_php()                returns a FrictionResult using the
                                  Packagist metadata API
  - load_transitive_counts_php() counts reverse deps from composer.lock

Both composer.json's `require`/`require-dev` and composer.lock's per-package
`require` sections use the same package-name convention: real Packagist
packages always contain a "/" (vendor/package); platform requirements
without one (php, ext-*, lib-*, composer-plugin-api, ...) are skipped.

Packagist's OSV coverage is partial (see ROADMAP.md) but the lookup is
unconditional like every other ecosystem — a package with no advisories
simply returns zero. Composer.json has no changelog/release-notes
integration, so breaking-signal detection is not available for this
ecosystem — breaking_signals is always empty. OSV advisory data uses
ecosystem="Packagist".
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
    "__pycache__", ".tox", ".nox",
})


def _is_real_package(name: str) -> bool:
    """Composer platform requirements (php, ext-*, lib-*, composer-*) have
    no vendor/package slash and are never resolved against Packagist."""
    return "/" in name


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_php(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from composer.json files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("composer.json")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_composer_json(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except (OSError, json.JSONDecodeError):
            continue
    return deps


def _from_composer_json(path: Path) -> list[Dependency]:
    """Parse the `require` and `require-dev` sections of composer.json."""
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    deps: list[Dependency] = []
    for section in ("require", "require-dev"):
        for name, version_spec in (data.get(section) or {}).items():
            if not _is_real_package(name):
                continue
            deps.append(Dependency(
                name=name,
                version_spec=str(version_spec),
                source_file="composer.json",
            ))
    return deps


# ---------------------------------------------------------------------------
# composer.lock parsing — resolved versions + reverse dependency counts
# ---------------------------------------------------------------------------


def _parse_composer_lock(text: str) -> tuple[dict[str, str], dict[str, int]]:
    """Return (resolved_versions, transitive_counts) from composer.lock JSON."""
    versions: dict[str, str] = {}
    reverse_deps: dict[str, int] = {}
    try:
        data: dict[str, Any] = json.loads(text)
    except json.JSONDecodeError:
        return versions, reverse_deps

    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            name = str(pkg.get("name") or "").lower()
            if not name:
                continue
            versions.setdefault(name, str(pkg.get("version") or ""))
            for req_name in (pkg.get("require") or {}):
                if _is_real_package(req_name):
                    key = req_name.lower()
                    reverse_deps[key] = reverse_deps.get(key, 0) + 1

    return versions, reverse_deps


def _from_composer_lock(name: str, root: Path) -> str:
    """Return the resolved version for a package from any composer.lock."""
    key = name.lower()
    for lock in sorted(root.rglob("composer.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            versions, _ = _parse_composer_lock(lock.read_text(encoding="utf-8"))
        except OSError:
            continue
        if key in versions:
            return versions[key]
    return ""


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_php(
    name: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from composer.lock, or fall back to spec."""
    if project_root is not None:
        v = _from_composer_lock(name, project_root)
        if v:
            return v
    clean = re.sub(r"[^0-9.]", "", version_spec.split("|")[0]) if version_spec else ""
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_php(project_root: Path) -> dict[str, int]:
    """Count, per package, how many other locked packages require it."""
    counts: dict[str, int] = {}
    for lock in sorted(project_root.rglob("composer.lock")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            _, reverse_deps = _parse_composer_lock(lock.read_text(encoding="utf-8"))
        except OSError:
            continue
        for name, count in reverse_deps.items():
            counts[name] = counts.get(name, 0) + count
    return counts


# ---------------------------------------------------------------------------
# Packagist API client
# ---------------------------------------------------------------------------


def _php_cache_path(package: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package)
    return CACHE_DIR / f"php_{safe}.json"


def _php_cache_read(package: str) -> dict[str, Any] | None:
    path = _php_cache_path(package)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _php_cache_write(package: str, payload: dict[str, Any]) -> None:
    path = _php_cache_path(package)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_php(package: str) -> dict[str, Any]:
    """Fetch all published versions (+ publish dates) for a Packagist
    package, with local cache."""
    cached = _php_cache_read(package)
    if cached is not None:
        return cached

    entries: list[dict[str, Any]] = []
    try:
        r = requests.get(
            f"https://repo.packagist.org/p2/{package}.json", timeout=10
        )
        r.raise_for_status()
        entries = (r.json().get("packages") or {}).get(package) or []
    except (requests.RequestException, ValueError, AttributeError):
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
        str(entry.get("version")): str(entry.get("time") or "") for entry in entries
    }
    # "abandoned" is package-wide on Packagist (string replacement name, or
    # bare `true`), not per-version like PyPI/npm/Hex yanks — but it's the
    # closest real signal Packagist exposes, so every entry carries the same
    # value.
    abandoned = bool(entries[0].get("abandoned")) if entries else False

    payload: dict[str, Any] = {
        "package": package,
        "latest_version": str(latest_version or "0.0.0"),
        "published_by_version": published_by_version,
        "abandoned": abandoned,
    }
    _php_cache_write(package, payload)
    return payload


def _php_months_outdated(published: str) -> float:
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


def compute_php(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a Packagist (vendor/package) dependency."""
    data = _fetch_php(dep["name"])
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_php(dep["name"], dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    published_by_version: dict[str, str] = data.get("published_by_version") or {}
    months = (
        _php_months_outdated(published_by_version.get(current, ""))
        if current != "0.0.0"
        else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="Packagist"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(
        dep["name"], latest, ecosystem="Packagist"
    )

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    yanked = current != "0.0.0" and bool(data.get("abandoned"))
    yanked_pts = 5 if yanked else 0

    score = min(100, jump_pts + transitive_pts + months_pts + cve_pts + yanked_pts)
    label, recommendation = _label(score)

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
    )
