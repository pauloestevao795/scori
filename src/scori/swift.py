"""Swift ecosystem adapter for scori (Swift Package Manager).

Thin adapter over the shared friction algorithm:
  - scan_swift()                   discovers dependencies from Package.swift
  - compute_swift()                returns a FrictionResult using GitHub
                                    releases/tags for github.com-hosted
                                    packages (the large majority in practice)
  - load_transitive_counts_swift() returns {} (Package.resolved pins are a
                                    flat list, not a dependency graph)

Package.swift is executable Swift source, not a declarative format, so
`.package(...)` calls are extracted with a small balanced-paren scanner and
regexes rather than a real parser — this mirrors the Gradle adapter's
approach to build.gradle(.kts). Dependency identity is the full repository
URL (matching OSV's "SwiftURL" ecosystem, which keys on the URL rather than
a short name); the last path segment of the URL is used as the lookup key
into Package.resolved and as the human-readable package name.

Swift Package Index requires an API token for most endpoints, which would
break scori's "no account required" guarantee — so, for github.com-hosted
packages (the common case), latest-version and publish-date data are read
from the GitHub Releases API instead (same data source golang.py already
uses for github.com-hosted Go modules). Non-GitHub-hosted packages cannot
be resolved and fall back to "unknown". CVE coverage is correspondingly
limited to what OSV's SwiftURL ecosystem has indexed from the GitHub
Advisory Database — breaking_signals is always empty (no changelog
scanning is attempted for this ecosystem).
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
from .friction import (
    CACHE_DIR,
    CACHE_TTL_SECONDS,
    _fetch_active_maintainers,
    _fetch_days_since_last_commit,
    _fetch_github_license,
    _fetch_github_releases,
    _fetch_osv,
    _fetch_scorecard_score,
    _find_balanced,
    _label,
    _version_jump,
)

_SKIP_DIRS = frozenset({
    ".build", ".git", "node_modules", ".venv", "dist", "build",
    "__pycache__", ".tox", ".nox",
})


# ---------------------------------------------------------------------------
# Package.swift scanner
# ---------------------------------------------------------------------------


def _find_package_calls(text: str) -> list[str]:
    """Return each balanced `.package(...)` call substring in Package.swift."""
    calls: list[str] = []
    for m in re.finditer(r"\.package\s*\(", text):
        call = _find_balanced(text, m.end() - 1, "(", ")")
        if call is not None:
            calls.append(call)
    return calls


def _extract_version_spec(call: str) -> str:
    for pattern in (
        r'from:\s*"([^"]+)"',
        r'exact:\s*"([^"]+)"',
        r'"(\d[^"]*)"\s*\.\.[<.]',
    ):
        m = re.search(pattern, call)
        if m:
            return m.group(1)
    return ""


def _package_identity(url: str) -> str:
    """Return the short package name (last URL path segment, no .git)."""
    cleaned = url.rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    return cleaned.rsplit("/", 1)[-1]


def scan_swift(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from Package.swift files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("Package.swift")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_package_swift(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except OSError:
            continue
    return deps


def _from_package_swift(path: Path) -> list[Dependency]:
    """Parse `.package(url: "...", ...)` dependency declarations."""
    text = path.read_text(encoding="utf-8")
    deps: list[Dependency] = []
    for call in _find_package_calls(text):
        m = re.search(r'url:\s*"([^"]+)"', call)
        if not m:
            continue
        url = m.group(1)
        deps.append(Dependency(
            name=url,
            version_spec=_extract_version_spec(call),
            source_file="Package.swift",
        ))
    return deps


# ---------------------------------------------------------------------------
# Package.resolved parsing (v1 and v2/v3)
# ---------------------------------------------------------------------------


def _parse_package_resolved(data: dict[str, Any]) -> dict[str, str]:
    """Return {identity_lower: version} from Package.resolved JSON."""
    versions: dict[str, str] = {}
    if "pins" in data:
        for pin in data.get("pins") or []:
            identity = str(pin.get("identity") or "").lower()
            version = (pin.get("state") or {}).get("version")
            if identity and version:
                versions[identity] = str(version)
    elif "object" in data:
        for pin in (data.get("object") or {}).get("pins") or []:
            url = str(pin.get("repositoryURL") or "")
            identity = _package_identity(url).lower()
            version = (pin.get("state") or {}).get("version")
            if identity and version:
                versions[identity] = str(version)
    return versions


def _from_package_resolved(identity: str, root: Path) -> str:
    """Return the resolved version for a package from any Package.resolved."""
    key = identity.lower()
    for lock in sorted(root.rglob("Package.resolved")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            data: dict[str, Any] = json.loads(lock.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        versions = _parse_package_resolved(data)
        if key in versions:
            return versions[key]
    return ""


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_swift(
    identity: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from Package.resolved, or fall back to spec."""
    if project_root is not None:
        v = _from_package_resolved(identity, project_root)
        if v:
            return v
    clean = version_spec.strip()
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_swift(project_root: Path) -> dict[str, int]:
    """Package.resolved pins are a flat list, not a dependency graph;
    returns {}."""
    return {}


# ---------------------------------------------------------------------------
# GitHub-backed metadata client
# ---------------------------------------------------------------------------

_GITHUB_URL_RE = re.compile(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?/?$")


def _github_owner_repo(url: str) -> tuple[str, str] | None:
    m = _GITHUB_URL_RE.search(url)
    return (m.group(1), m.group(2)) if m else None


def _swift_cache_path(url: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", url)
    return CACHE_DIR / f"swift_{safe}.json"


def _swift_cache_read(url: str) -> dict[str, Any] | None:
    path = _swift_cache_path(url)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _swift_cache_write(url: str, payload: dict[str, Any]) -> None:
    path = _swift_cache_path(url)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_swift(url: str) -> dict[str, Any]:
    """Fetch latest-version metadata for a Swift package, with local cache.

    Only github.com-hosted packages can be resolved; everything else
    returns latest_version="0.0.0" (unknown)."""
    cached = _swift_cache_read(url)
    if cached is not None:
        return cached

    releases: list[dict[str, Any]] = []
    owner_repo = _github_owner_repo(url)
    if owner_repo is not None:
        with contextlib.suppress(requests.RequestException):
            releases = _fetch_github_releases(*owner_repo)

    parsed: list[tuple[Version, dict[str, Any]]] = []
    for rel in releases:
        tag = (rel.get("tag_name") or "").lstrip("v")
        with contextlib.suppress(InvalidVersion):
            parsed.append((Version(tag), rel))

    stable = [p for p in parsed if not p[0].is_prerelease]
    pool = stable or parsed
    latest_version = "0.0.0"
    if pool:
        best_tag = str(max(pool, key=lambda x: x[0])[1].get("tag_name") or "")
        latest_version = best_tag.lstrip("v") or "0.0.0"

    published_by_version = {
        (rel.get("tag_name") or "").lstrip("v"): str(rel.get("published_at") or "")
        for rel in releases
    }

    payload: dict[str, Any] = {
        "url": url,
        "latest_version": latest_version,
        "published_by_version": published_by_version,
    }
    _swift_cache_write(url, payload)
    return payload


def _swift_months_outdated(published: str) -> float:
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


def compute_swift(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a Swift package dependency (identified by
    its repository URL)."""
    url = dep["name"]
    identity = _package_identity(url)
    data = _fetch_swift(url)
    latest = data.get("latest_version") or "0.0.0"
    owner_repo = _github_owner_repo(url)
    scorecard_score = _fetch_scorecard_score(*owner_repo) if owner_repo else None
    license_id = _fetch_github_license(*owner_repo) if owner_repo else None
    active_maintainers = _fetch_active_maintainers(*owner_repo) if owner_repo else None
    days_since_last_commit = (
        _fetch_days_since_last_commit(*owner_repo) if owner_repo else None
    )
    current = _resolve_version_swift(identity, dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    published_by_version: dict[str, str] = data.get("published_by_version") or {}
    months = (
        _swift_months_outdated(published_by_version.get(current, ""))
        if current != "0.0.0"
        else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            url, current, ecosystem="SwiftURL"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(url, latest, ecosystem="SwiftURL")

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    score = min(100, jump_pts + transitive_pts + months_pts + cve_pts)
    if latest == "0.0.0":
        score = 0
    label, recommendation = _label(score, latest_resolved=latest != "0.0.0")

    return FrictionResult(
        name=identity,
        current_version=current,
        latest_version=latest,
        score=score,
        label=label,
        version_jump=jump,
        breaking_signals=[],
        transitive_affected=transitive_affected,
        months_outdated=months,
        yanked=False,
        recommendation=recommendation,
        cve_current=cve_current_total,
        cve_latest=cve_latest_total,
        cwe_ids=cwe_ids,
        scorecard_score=scorecard_score,
        license=license_id,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=active_maintainers,
        days_since_last_commit=days_since_last_commit,
    )
