"""Node.js / npm ecosystem adapter for scori.

Thin adapter over the shared friction algorithm:
  - scan_npm()      discovers dependencies from package.json files
  - compute_npm()   returns a FrictionResult using npm registry data
  - load_transitive_counts_npm()  counts reverse deps from package-lock.json

The scoring components are identical to the Python adapter (version jump,
breaking signals, transitive deps, CVEs via OSV, months outdated, deprecated).

A scoped package (e.g. "@acme/internal-lib") only published to a private
registry is resolved via .npmrc (project-local, then ~/.npmrc — the same
two files `npm install` itself reads), including per-scope registry
overrides and per-registry auth tokens. See _npm_registry_for(). No
.npmrc configuring a non-default registry means zero behavior change.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import requests

from ._types import Dependency, FrictionResult, VersionJump
from .friction import (
    CACHE_DIR,
    CACHE_TTL_SECONDS,
    _fetch_active_maintainers,
    _fetch_days_since_last_commit,
    _fetch_github_changelog,
    _fetch_github_releases,
    _fetch_osv,
    _fetch_scorecard_score,
    _label,
    _scan_breaking,
    _version_jump,
)
from .typosquat import check_typosquat

_SKIP_DIRS = frozenset({
    "node_modules", ".git", ".venv", "dist", "build",
    "__pycache__", ".tox", ".nox",
})


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_npm(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from package.json files under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("package.json")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            data: dict[str, Any] = json.loads(manifest.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        for section in ("dependencies", "devDependencies"):
            for name, spec in (data.get(section) or {}).items():
                key = name.lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(Dependency(
                        name=name,
                        version_spec=spec if isinstance(spec, str) else "",
                        source_file=manifest.name,
                    ))
    return deps


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_npm(
    name: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from lockfiles, node_modules, or spec."""
    if project_root is not None:
        v = _from_package_lock(name, project_root)
        if v:
            return v[0]
        v = _from_yarn_lock(name, project_root)
        if v:
            return v[0]
        v = _from_pnpm_lock(name, project_root)
        if v:
            return v[0]
        nm_pkg = project_root / "node_modules" / name / "package.json"
        if nm_pkg.exists():
            try:
                d: dict[str, Any] = json.loads(nm_pkg.read_text(encoding="utf-8"))
                ver = d.get("version") or ""
                if ver:
                    return str(ver)
            except (json.JSONDecodeError, OSError):
                pass

    # Strip semver range operators to get the lower-bound version
    clean = re.sub(r"[~^>=<\s]", "", version_spec.split(" ")[0])
    if clean and re.match(r"^\d+\.", clean):
        return clean
    return "0.0.0"


def _from_package_lock(name: str, root: Path) -> list[str]:
    """Resolve version from package-lock.json (supports v1, v2, v3)."""
    lock = root / "package-lock.json"
    if not lock.exists():
        return []
    try:
        data: dict[str, Any] = json.loads(lock.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    if (data.get("lockfileVersion") or 1) >= 2:
        pkgs = data.get("packages") or {}
        entry = pkgs.get(f"node_modules/{name}") or pkgs.get(name)
        if entry and entry.get("version"):
            return [str(entry["version"])]
    deps = data.get("dependencies") or {}
    entry = deps.get(name)
    if entry and entry.get("version"):
        return [str(entry["version"])]
    return []


def _from_yarn_lock(name: str, root: Path) -> list[str]:
    """Resolve version from yarn.lock (classic v1 and berry v2 formats)."""
    lock = root / "yarn.lock"
    if not lock.exists():
        return []
    try:
        text = lock.read_text(encoding="utf-8")
    except OSError:
        return []
    in_block = False
    for line in text.splitlines():
        if not in_block:
            # Block header contains the package name followed by @spec:
            pattern = r'"?' + re.escape(name) + r"@"
            if re.search(pattern, line) and line.rstrip().endswith(":"):
                in_block = True
        else:
            m = re.match(r'\s+version\s+"?([^\s"]+)"?', line)
            if m:
                return [m.group(1)]
            if line and not line[0].isspace():
                in_block = False
    return []


def _from_pnpm_lock(name: str, root: Path) -> list[str]:
    """Resolve version from pnpm-lock.yaml (v6, v8, v9 formats)."""
    lock = root / "pnpm-lock.yaml"
    if not lock.exists():
        return []
    try:
        text = lock.read_text(encoding="utf-8")
    except OSError:
        return []
    # Matches: "  /express@4.18.2:" or "  express@4.18.2:" or "  /@scope/pkg@1.0.0:"
    pattern = re.compile(
        r"^\s+/?" + re.escape(name) + r"@(\d[^\s:{]+)",
        re.MULTILINE,
    )
    m = pattern.search(text)
    if m:
        return [m.group(1)]
    return []


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_npm(project_root: Path) -> dict[str, int]:
    """Count reverse deps (packages that list each dep) from package-lock.json."""
    lock = project_root / "package-lock.json"
    if not lock.exists():
        return {}
    try:
        data: dict[str, Any] = json.loads(lock.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    counts: dict[str, int] = {}
    for info in (data.get("packages") or {}).values():
        for dep_name in (info.get("dependencies") or {}):
            key = dep_name.lower()
            counts[key] = counts.get(key, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# npm registry client
# ---------------------------------------------------------------------------


def _npm_cache_path(package: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package)
    return CACHE_DIR / f"npm_{safe}.json"


def _npm_cache_read(package: str) -> dict[str, Any] | None:
    path = _npm_cache_path(package)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _npm_cache_write(package: str, payload: dict[str, Any]) -> None:
    path = _npm_cache_path(package)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _npm_scripts_cache_path(package: str, version: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", f"{package}_{version}")
    return CACHE_DIR / f"npmscripts_{safe}.json"


def _npm_scripts_cache_read(package: str, version: str) -> dict[str, Any] | None:
    path = _npm_scripts_cache_path(package, version)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _npm_scripts_cache_write(
    package: str, version: str, payload: dict[str, Any]
) -> None:
    path = _npm_scripts_cache_path(package, version)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


_INSTALL_HOOK_SCRIPTS = ("preinstall", "install", "postinstall")


def _npm_install_script_risk(
    package: str, version: str, project_root: Path | None = None
) -> tuple[bool | None, list[str]]:
    """Whether installing `package@version` runs a lifecycle hook that can
    execute arbitrary code at install time — the exact mechanism behind
    real incidents like node-ipc (2022) and event-stream (2018). Only
    `preinstall`, `install`, and `postinstall` run automatically on a
    consumer's `npm install` (unlike e.g. `prepare`/`test`, which don't),
    per npm's own lifecycle-script documentation. One extra per-version
    registry request, cached separately from the main per-package payload
    since it's keyed by version, not by package. `None` means the
    per-version manifest couldn't be fetched at all — not a claim that the
    package is safe.
    """
    if version == "0.0.0":
        return None, []
    cached = _npm_scripts_cache_read(package, version)
    if cached is None:
        registry = _npm_registry_for(package, project_root)
        base_url = registry.url if registry is not None else "https://registry.npmjs.org"
        headers = {}
        if registry is not None and registry.token:
            headers["Authorization"] = f"Bearer {registry.token}"
        try:
            r = requests.get(
                f"{base_url}/{package}/{version}", headers=headers, timeout=10
            )
            r.raise_for_status()
            raw_scripts = cast(dict[str, Any], r.json()).get("scripts")
        except (requests.RequestException, ValueError):
            return None, []
        cached = {"scripts": raw_scripts if isinstance(raw_scripts, dict) else {}}
        _npm_scripts_cache_write(package, version, cached)

    scripts = cached.get("scripts") or {}
    found = [
        f"{hook}: {str(scripts[hook])[:80]}"
        for hook in _INSTALL_HOOK_SCRIPTS
        if scripts.get(hook)
    ]
    return (True, found) if found else (False, [])


# ---------------------------------------------------------------------------
# private/internal npm registry (.npmrc)
# ---------------------------------------------------------------------------
#
# A scoped package like "@acme/internal-lib" routinely only exists in a
# company's own npm registry (Artifactory, Verdaccio, GitHub Packages,
# ...), never on the public registry.npmjs.org — which legitimately 404s
# for it. _npm_registry_for() reads the same two .npmrc files `npm
# install` itself reads (project-local, then user-level) to find the
# registry (and its auth token) npm would actually use for that package,
# so _fetch_npm queries the right place instead of settling for "not
# found" on the public registry.


@dataclass(frozen=True)
class _NpmRegistry:
    url: str
    token: str | None = None


_NPMRC_USER_PATH = Path.home() / ".npmrc"

_NPMRC_ENV_VAR_RE = re.compile(r"\$\{(\w+)\}")


def _expand_npmrc_env(value: str) -> str:
    return _NPMRC_ENV_VAR_RE.sub(lambda m: os.environ.get(m.group(1), ""), value)


def _parse_npmrc(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    settings: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        settings[key.strip()] = _expand_npmrc_env(value.strip())
    return settings


def _npm_registry_for(package: str, project_root: Path | None) -> _NpmRegistry | None:
    """Resolve the registry + auth token npm itself would use for `package`,
    merging user-level ~/.npmrc with project-local .npmrc (which takes
    precedence, exactly like npm itself). Supports scoped-package registry
    overrides (`@scope:registry=`) and per-registry auth tokens
    (`//host/path/:_authToken=`), including ${ENV_VAR} interpolation — how
    most setups keep real tokens out of a committed .npmrc."""
    merged: dict[str, str] = {}
    paths = [_NPMRC_USER_PATH]
    if project_root is not None:
        paths.append(Path(project_root) / ".npmrc")
    for p in paths:
        merged.update(_parse_npmrc(p))
    if not merged:
        return None

    scope = package.split("/")[0] if package.startswith("@") else None
    registry = (merged.get(f"{scope}:registry") if scope else None) or merged.get(
        "registry"
    )
    if not registry:
        return None
    registry = registry.rstrip("/")

    token = None
    host_path = re.sub(r"^https?:", "", registry)
    for key, value in merged.items():
        if key.startswith(host_path) and key.endswith(":_authToken"):
            token = value or None
            break
    return _NpmRegistry(url=registry, token=token)


def _fetch_npm(package: str, project_root: Path | None = None) -> dict[str, Any]:
    """Fetch npm registry metadata + GitHub releases, with local cache."""
    cached = _npm_cache_read(package)
    if cached is not None:
        return cached

    registry = _npm_registry_for(package, project_root)
    base_url = registry.url if registry is not None else "https://registry.npmjs.org"
    headers = {}
    if registry is not None and registry.token:
        headers["Authorization"] = f"Bearer {registry.token}"

    url = f"{base_url}/{package}"
    try:
        r = requests.get(url, headers=headers, timeout=10)
        r.raise_for_status()
        data = cast(dict[str, Any], r.json())
    except (requests.RequestException, ValueError):
        return {"npm": {}, "releases": [], "changelog": "", "_unavailable": True}

    # Extract GitHub repo URL from repository field
    repo_raw = data.get("repository") or {}
    repo_url = repo_raw.get("url") if isinstance(repo_raw, dict) else str(repo_raw)
    owner_repo: tuple[str, str] | None = None
    if repo_url:
        m = re.search(r"github\.com/([^/]+)/([^/#?\.]+)", str(repo_url))
        if m:
            owner_repo = (m.group(1), m.group(2).removesuffix(".git"))

    releases: list[dict[str, Any]] = []
    changelog = ""
    if owner_repo is not None:
        try:
            releases = _fetch_github_releases(*owner_repo)
        except requests.RequestException:
            releases = []
        try:
            changelog = _fetch_github_changelog(*owner_repo)
        except requests.RequestException:
            changelog = ""

    # Store a trimmed payload — skip the full versions dict (can be >1 MB)
    # Keep only deprecated version names to check yanked status cheaply.
    deprecated_versions = [
        ver
        for ver, vdata in (data.get("versions") or {}).items()
        if (vdata or {}).get("deprecated")
    ]
    license_raw = data.get("license")
    license_field: str | None = license_raw if isinstance(license_raw, str) else None
    if not license_field and isinstance(data.get("licenses"), list):
        legacy = data["licenses"]
        if legacy and isinstance(legacy[0], dict):
            legacy_type = legacy[0].get("type")
            license_field = legacy_type if isinstance(legacy_type, str) else None
    payload: dict[str, Any] = {
        "npm": {
            "name": data.get("name"),
            "dist-tags": data.get("dist-tags"),
            "time": data.get("time"),
            "repository": data.get("repository"),
            "deprecated_versions": deprecated_versions,
            "license": license_field,
        },
        "releases": releases,
        "changelog": changelog,
        "owner_repo": owner_repo,
    }
    _npm_cache_write(package, payload)
    return payload


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _npm_months_outdated(npm_data: dict[str, Any], current: str) -> float:
    time_field = npm_data.get("time") or {}
    pub = time_field.get(current)
    if not pub:
        return 0.0
    try:
        published = datetime.fromisoformat(pub.rstrip("Z")).replace(tzinfo=UTC)
        return (datetime.now(UTC) - published).days / 30.44
    except (ValueError, TypeError):
        return 0.0


def _npm_is_deprecated(npm_data: dict[str, Any], version: str) -> bool:
    return version in (npm_data.get("deprecated_versions") or [])


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------


def compute_npm(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for an npm dependency."""
    data = _fetch_npm(dep["name"], project_root=project_root)
    typosquat_risk, typosquat_similar_to = check_typosquat(dep["name"], "npm")

    if data.get("_unavailable"):
        current = _resolve_version_npm(dep["name"], dep["version_spec"], project_root)
        return FrictionResult(
            name=dep["name"],
            current_version=current,
            latest_version=current,
            score=0,
            label="Unknown",
            version_jump="unknown",
            breaking_signals=[],
            transitive_affected=transitive_affected,
            months_outdated=0.0,
            yanked=False,
            recommendation="Registry unavailable — retry when network is restored",
            cve_current=-1,
            cve_latest=-1,
            cwe_ids=[],
            scorecard_score=None,
            license=None,
            license_incompatible=None,
            install_script_risk=None,
            install_script_signals=[],
            typosquat_risk=typosquat_risk,
            typosquat_similar_to=typosquat_similar_to,
            active_maintainers=None,
            days_since_last_commit=None,
        )

    npm: dict[str, Any] = data["npm"]
    releases: list[dict[str, Any]] = data["releases"]
    changelog: str = data.get("changelog") or ""
    owner_repo = data.get("owner_repo")
    scorecard_score = _fetch_scorecard_score(*owner_repo) if owner_repo else None
    active_maintainers = _fetch_active_maintainers(*owner_repo) if owner_repo else None
    days_since_last_commit = (
        _fetch_days_since_last_commit(*owner_repo) if owner_repo else None
    )

    dist_tags = npm.get("dist-tags") or {}
    latest = str(dist_tags.get("latest") or "0.0.0")
    current = _resolve_version_npm(dep["name"], dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)
    signals = _scan_breaking(releases, current, latest, changelog)
    signal_pts = min(20, 4 * len(signals))
    transitive_pts = min(15, 3 * transitive_affected)
    months = _npm_months_outdated(npm, current)
    months_pts = min(10, int(months))
    deprecated = _npm_is_deprecated(npm, current)
    deprecated_pts = 5 if deprecated else 0

    if current != "0.0.0":
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="npm"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(dep["name"], latest, ecosystem="npm")

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    score = min(
        100,
        jump_pts + signal_pts + transitive_pts + months_pts + deprecated_pts + cve_pts,
    )
    if latest == "0.0.0":
        score = 0
    label, recommendation = _label(score, latest_resolved=latest != "0.0.0")
    install_script_risk, install_script_signals = _npm_install_script_risk(
        dep["name"], current, project_root
    )

    return FrictionResult(
        name=dep["name"],
        current_version=current,
        latest_version=latest,
        score=score,
        label=label,
        version_jump=jump,
        breaking_signals=signals,
        transitive_affected=transitive_affected,
        months_outdated=months,
        yanked=deprecated,
        recommendation=recommendation,
        cve_current=cve_current_total,
        cve_latest=cve_latest_total,
        cwe_ids=cwe_ids,
        scorecard_score=scorecard_score,
        license=npm.get("license"),
        license_incompatible=None,
        install_script_risk=install_script_risk,
        install_script_signals=install_script_signals,
        typosquat_risk=typosquat_risk,
        typosquat_similar_to=typosquat_similar_to,
        active_maintainers=active_maintainers,
        days_since_last_commit=days_since_last_commit,
    )
