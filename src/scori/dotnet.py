"""C# / .NET ecosystem adapter for scori (NuGet).

Thin adapter over the shared friction algorithm:
  - scan_dotnet()                   discovers dependencies from *.csproj and
                                     packages.config files
  - compute_dotnet()                returns a FrictionResult using the
                                     NuGet V3 API
  - load_transitive_counts_dotnet() returns {} (no lockfile is parsed — most
                                     .NET projects don't commit one)

Dependency identity is the NuGet package ID. Module metadata is fetched from
the NuGet V3 flat-container and registration endpoints. NuGet has no
changelog/release-notes integration, so breaking-signal detection is not
available for this ecosystem — breaking_signals is always empty.
OSV advisory data uses ecosystem="NuGet".
"""

from __future__ import annotations

import contextlib
import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

import defusedxml.ElementTree as DefusedET
import requests
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionResult, VersionJump
from .friction import CACHE_DIR, CACHE_TTL_SECONDS, _fetch_osv, _label, _version_jump

_SKIP_DIRS = frozenset({
    "bin", "obj", ".git", "node_modules", ".venv", "dist",
    "__pycache__", ".tox", ".nox",
})


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_dotnet(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from *.csproj and packages.config files."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("*.csproj")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_csproj(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except (OSError, ET.ParseError):
            continue

    for manifest in sorted(root.rglob("packages.config")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_packages_config(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except (OSError, ET.ParseError):
            continue
    return deps


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _from_csproj(path: Path) -> list[Dependency]:
    """Parse <PackageReference> items from an SDK-style or legacy .csproj."""
    root = DefusedET.fromstring(path.read_text(encoding="utf-8"))
    deps: list[Dependency] = []
    for el in root.iter():
        if _strip_ns(el.tag) != "PackageReference":
            continue
        name = el.get("Include") or el.get("Update") or ""
        if not name:
            continue
        version = el.get("Version") or ""
        if not version:
            for child in el:
                if _strip_ns(child.tag) == "Version":
                    version = (child.text or "").strip()
        deps.append(Dependency(
            name=name,
            version_spec=version,
            source_file=path.name,
        ))
    return deps


def _from_packages_config(path: Path) -> list[Dependency]:
    """Parse legacy <package id=".." version=".." /> entries."""
    root = DefusedET.fromstring(path.read_text(encoding="utf-8"))
    deps: list[Dependency] = []
    for el in root:
        if _strip_ns(el.tag) != "package":
            continue
        name = el.get("id") or ""
        if not name:
            continue
        deps.append(Dependency(
            name=name,
            version_spec=el.get("version") or "",
            source_file="packages.config",
        ))
    return deps


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_dotnet(version_spec: str) -> str:
    """The manifest version attribute is the installed version for NuGet —
    there is no separate lockfile to resolve against in the common case."""
    clean = version_spec.strip().lstrip("[(").rstrip("])")
    clean = clean.split(",")[0].strip()
    if clean and re.match(r"^\d+(\.\d+)*", clean):
        return clean
    return "0.0.0"


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_dotnet(project_root: Path) -> dict[str, int]:
    """No lockfile is parsed for .NET projects; returns {}."""
    return {}


# ---------------------------------------------------------------------------
# NuGet V3 API client
# ---------------------------------------------------------------------------


def _dotnet_cache_path(package_id: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package_id)
    return CACHE_DIR / f"dotnet_{safe}.json"


def _dotnet_cache_read(package_id: str) -> dict[str, Any] | None:
    path = _dotnet_cache_path(package_id)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _dotnet_cache_write(package_id: str, payload: dict[str, Any]) -> None:
    path = _dotnet_cache_path(package_id)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _pick_latest_version(versions: list[str]) -> str:
    """Return the highest stable version, falling back to the highest
    pre-release when a package has never shipped a stable release."""
    parsed: list[tuple[Version, str]] = []
    for v in versions:
        with contextlib.suppress(InvalidVersion):
            parsed.append((Version(v), v))
    if not parsed:
        return "0.0.0"
    stable = [p for p in parsed if not p[0].is_prerelease]
    pool = stable or parsed
    return max(pool, key=lambda x: x[0])[1]


def _fetch_dotnet(package_id: str) -> dict[str, Any]:
    """Fetch latest-version metadata for a NuGet package, with local cache."""
    cached = _dotnet_cache_read(package_id)
    if cached is not None:
        return cached

    pkg_lower = quote(package_id.lower(), safe="")
    latest_version = "0.0.0"
    try:
        r = requests.get(
            f"https://api.nuget.org/v3-flatcontainer/{pkg_lower}/index.json",
            timeout=10,
        )
        r.raise_for_status()
        versions: list[str] = r.json().get("versions") or []
        latest_version = _pick_latest_version(versions)
    except (requests.RequestException, ValueError, KeyError):
        pass

    payload: dict[str, Any] = {
        "package_id": package_id,
        "latest_version": latest_version,
    }
    _dotnet_cache_write(package_id, payload)
    return payload


_dotnet_version_info_cache: dict[tuple[str, str], dict[str, Any]] = {}


def _dotnet_catalog_license(catalog_entry_url: str) -> str | None:
    """Fetch the NuGet catalog leaf a registration leaf's `catalogEntry`
    points to, for `licenseExpression` (preferred, SPDX) or `licenseUrl`
    (legacy fallback, not a parseable identifier — returned as-is and left
    for license_policy's free-text classifier to bucket as "unknown").
    A separate request because registration5-semver1 (the non-gzipped,
    per-version leaf this adapter otherwise uses) only links to the catalog
    entry rather than embedding it."""
    try:
        r = requests.get(catalog_entry_url, timeout=5)
        if not r.ok:
            return None
        body = r.json()
    except (requests.RequestException, ValueError):
        return None
    expression = body.get("licenseExpression")
    if isinstance(expression, str) and expression.strip():
        return expression.strip()
    url = body.get("licenseUrl")
    return url.strip() if isinstance(url, str) and url.strip() else None


def _dotnet_version_info(package_id: str, version: str) -> dict[str, Any]:
    """Return {"published": ISO str, "listed": bool, "license": str|None}
    for one package version.

    NuGet's per-version registration leaf carries `published`/`listed` in a
    single response, so "unlisted" (NuGet's yank equivalent — hidden from
    search but still downloadable) reuses the same request as "months
    outdated" instead of needing a separate network call. `license` needs
    one more request (see _dotnet_catalog_license) since this leaf only
    links to the catalog entry rather than embedding it.
    """
    key = (package_id.lower(), version)
    if key in _dotnet_version_info_cache:
        return _dotnet_version_info_cache[key]
    info: dict[str, Any] = {"published": "", "listed": True, "license": None}
    try:
        r = requests.get(
            f"https://api.nuget.org/v3/registration5-semver1/"
            f"{package_id.lower()}/{version.lower()}.json",
            timeout=5,
        )
        if r.ok:
            body = r.json()
            catalog_entry = body.get("catalogEntry")
            info = {
                "published": str(body.get("published") or ""),
                "listed": bool(body.get("listed", True)),
                "license": (
                    _dotnet_catalog_license(catalog_entry)
                    if isinstance(catalog_entry, str)
                    else None
                ),
            }
    except (requests.RequestException, ValueError):
        pass
    _dotnet_version_info_cache[key] = info
    return info


def _dotnet_months_outdated(package_id: str, version: str) -> float:
    published = _dotnet_version_info(package_id, version)["published"]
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


def compute_dotnet(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a NuGet package dependency."""
    data = _fetch_dotnet(dep["name"])
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_dotnet(dep["version_spec"])

    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)

    transitive_pts = min(15, 3 * transitive_affected)
    months = (
        _dotnet_months_outdated(dep["name"], current) if current != "0.0.0" else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="NuGet"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(
        dep["name"], latest, ecosystem="NuGet"
    )

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    version_info = (
        _dotnet_version_info(dep["name"], current) if current != "0.0.0" else {}
    )
    listed = version_info.get("listed", True) if current != "0.0.0" else True
    yanked = current != "0.0.0" and not listed
    yanked_pts = 5 if yanked else 0
    license_id = version_info.get("license") if current != "0.0.0" else None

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
        license=license_id,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )
