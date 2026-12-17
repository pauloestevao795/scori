"""Java ecosystem adapter for scori (Maven + Gradle).

Thin adapter over the shared friction algorithm:
  - scan_java()                   discovers dependencies from pom.xml and
                                   build.gradle / build.gradle.kts files
  - compute_java()                returns a FrictionResult using the Maven
                                   Central Search API
  - load_transitive_counts_java() returns {} (gradle.lockfile pins resolved
                                   versions per configuration but does not
                                   expose a reverse dependency graph)

Dependency identity is the Maven coordinate "groupId:artifactId" (also the
OSV/PURL package name for ecosystem="Maven"). Maven Central has no
changelog/release-notes integration, so breaking-signal detection is not
available for this ecosystem — breaking_signals is always empty.

Multi-module Maven projects routinely omit a dependency's <version> entirely
and rely on a parent POM's <dependencyManagement> (directly, or via a
<scope>import</scope> BOM) to supply it — this is the standard Spring Boot
convention, among others. `_effective_dependency_management()` resolves this
by walking the <parent> chain and any BOM imports, preferring a POM already
present in the scanned project tree (`_build_local_pom_index()`) and falling
back to fetching the real POM from Maven Central otherwise. Local POMs are
matched by (groupId, artifactId) only, ignoring version — in a multi-repo
checkout the version referenced by an import frequently doesn't exactly
match whatever happens to be checked out locally, and using the local copy
anyway is a better approximation than a network fetch that would 404 for a
private/internal artifact. Unreachable or private artifacts (common for
internal company BOMs) are skipped rather than aborting the whole chain.
Version ranges (e.g. "[1.0,2.0)") are not resolved to a concrete version —
same documented limitation as everywhere else in this project.
"""

from __future__ import annotations

import json
import re
import time
import tomllib
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

import defusedxml.ElementTree as DefusedET
import requests

from ._types import Dependency, FrictionResult, VersionJump
from .friction import CACHE_DIR, CACHE_TTL_SECONDS, _fetch_osv, _label, _version_jump

_SKIP_DIRS = frozenset({
    "target", "build", ".git", "node_modules", ".venv", "dist",
    "__pycache__", ".tox", ".nox", ".gradle",
})

_SCORI_UA = "scori/1.3.0 (https://github.com/pauloestevao795/scori)"

_GRADLE_DEP_RE = re.compile(
    r"(?:implementation|api|compile|testImplementation|testCompile|"
    r"runtimeOnly|compileOnly|annotationProcessor)"
    r"""\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"$]+)['"]"""
)

# Gradle version-catalog accessor, e.g. `implementation(libs.guava)` or
# `implementation(libs.androidx.core.ktx)`.
_GRADLE_CATALOG_REF_RE = re.compile(
    r"(?:implementation|api|compile|testImplementation|testCompile|"
    r"runtimeOnly|compileOnly|annotationProcessor)"
    r"\s*\(?\s*libs\.([A-Za-z0-9._]+)"
)

_LOCKFILE_LINE_RE = re.compile(r"^([^:#=\s]+):([^:#=\s]+):([^=\s]+)=")

_MAVEN_CENTRAL_BASE = "https://repo1.maven.org/maven2"
_MAX_POM_DEPTH = 12
_MAX_REMOTE_POM_FETCHES = 50
_PROPERTY_RE = re.compile(r"\$\{([^}]+)\}")

# search.maven.org returns 403/429 under concurrent load (a large project's
# worker pool hammering it), not because the coordinate itself is invalid —
# retry those with backoff before giving up.
_MAVEN_SEARCH_MAX_ATTEMPTS = 3
_MAVEN_SEARCH_RETRY_STATUSES = {403, 429, 500, 502, 503, 504}
_MAVEN_SEARCH_BACKOFF_BASE = 0.5

_remote_pom_fetch_count = 0


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_java(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from pom.xml and build.gradle(.kts) files."""
    global _remote_pom_fetch_count
    _remote_pom_fetch_count = 0

    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    local_index = _build_local_pom_index(root)

    for manifest in sorted(root.rglob("pom.xml")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_pom_xml(manifest, local_index):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except (OSError, ET.ParseError):
            continue

    catalog = _load_version_catalog(root)
    for pattern in ("build.gradle", "build.gradle.kts"):
        for manifest in sorted(root.rglob(pattern)):
            if any(part in _SKIP_DIRS for part in manifest.parts):
                continue
            try:
                for dep in _from_build_gradle(manifest, catalog):
                    key = dep["name"].lower()
                    if key not in seen:
                        seen.add(key)
                        deps.append(dep)
            except OSError:
                continue
    return deps


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _resolve_property(value: str, properties: dict[str, str]) -> str:
    """Resolve a version string that is *entirely* a single ${property}
    token; partial/concatenated interpolation is not supported (same
    limitation as every other property reference in this adapter)."""
    m = re.fullmatch(_PROPERTY_RE, value.strip())
    return properties.get(m.group(1), "") if m else value


def _parse_pom_structure(root: ET.Element) -> dict[str, Any]:
    """Parse a single pom.xml's own identity, <parent>, <properties>,
    <dependencyManagement>, and top-level <dependencies> — one file, no
    recursion into parents or BOM imports."""
    own: dict[str, str] = {}
    parent: dict[str, str] | None = None
    properties: dict[str, str] = {}
    dependency_management: list[dict[str, str]] = []
    dependencies: list[dict[str, str]] = []

    for el in root:
        tag = _strip_ns(el.tag)
        if tag in ("groupId", "artifactId", "version"):
            own[tag] = (el.text or "").strip()
        elif tag == "parent":
            parent = {_strip_ns(c.tag): (c.text or "").strip() for c in el}
        elif tag == "properties":
            for child in el:
                properties[_strip_ns(child.tag)] = (child.text or "").strip()
        elif tag == "dependencyManagement":
            for deps_el in el:
                if _strip_ns(deps_el.tag) != "dependencies":
                    continue
                for dep_el in deps_el:
                    if _strip_ns(dep_el.tag) != "dependency":
                        continue
                    dependency_management.append(
                        {_strip_ns(c.tag): (c.text or "").strip() for c in dep_el}
                    )
        elif tag == "dependencies":
            for dep_el in el:
                if _strip_ns(dep_el.tag) != "dependency":
                    continue
                dependencies.append(
                    {_strip_ns(c.tag): (c.text or "").strip() for c in dep_el}
                )

    return {
        "group_id": own.get("groupId") or (parent.get("groupId", "") if parent else ""),
        "artifact_id": own.get("artifactId", ""),
        "version": own.get("version") or (parent.get("version", "") if parent else ""),
        "parent": parent,
        "properties": properties,
        "dependency_management": dependency_management,
        "dependencies": dependencies,
    }


def _build_local_pom_index(root: Path) -> dict[tuple[str, str], dict[str, Any]]:
    """Parse every pom.xml under root once, indexed by (groupId, artifactId).

    Lets <parent> and BOM <scope>import</scope> references resolve against
    the project's own checkout without a network call, when the referenced
    module is part of the same local tree."""
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for manifest in sorted(root.rglob("pom.xml")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            text = manifest.read_text(encoding="utf-8")
            parsed = _parse_pom_structure(DefusedET.fromstring(text))
        except (OSError, ET.ParseError):
            continue
        key = (parsed["group_id"], parsed["artifact_id"])
        if key[0] and key[1]:
            index[key] = parsed
    return index


def _java_pom_cache_key(group: str, artifact: str, version: str) -> str:
    return f"pom_{group}_{artifact}_{version}"


def _fetch_remote_pom(group: str, artifact: str, version: str) -> dict[str, Any] | None:
    """Fetch + parse a POM from Maven Central, with local cache. Returns
    None if the artifact can't be resolved (private repo, 404, bad XML),
    or if this scan already hit _MAX_REMOTE_POM_FETCHES (a crafted pom.xml
    with many distinct fake BOM-import coordinates could otherwise force
    unbounded sequential network calls — not cached, since hitting the
    budget says nothing about whether the artifact itself exists)."""
    global _remote_pom_fetch_count
    cache_key = _java_pom_cache_key(group, artifact, version)
    cached = _java_cache_read(cache_key)
    if cached is not None:
        return cached if cached.get("found") else None
    if _remote_pom_fetch_count >= _MAX_REMOTE_POM_FETCHES:
        return None
    _remote_pom_fetch_count += 1

    group_path = "/".join(quote(p, safe="") for p in group.split("."))
    artifact_q, version_q = quote(artifact, safe=""), quote(version, safe="")
    url = (
        f"{_MAVEN_CENTRAL_BASE}/{group_path}/{artifact_q}/{version_q}/"
        f"{artifact_q}-{version_q}.pom"
    )
    parsed: dict[str, Any] | None = None
    try:
        r = requests.get(url, headers={"User-Agent": _SCORI_UA}, timeout=10)
        if r.ok:
            parsed = _parse_pom_structure(DefusedET.fromstring(r.text))
    except (requests.RequestException, ET.ParseError):
        parsed = None

    if parsed is not None:
        _java_cache_write(cache_key, {"found": True, **parsed})
        return parsed
    _java_cache_write(cache_key, {"found": False})
    return None


_pom_resolution_memo: dict[
    tuple[str, str, str], tuple[dict[tuple[str, str], str], dict[str, str]]
] = {}


def _resolve_pom_identity(
    group: str,
    artifact: str,
    version: str,
    local_index: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any] | None:
    """Return a parsed POM for (group, artifact, version): a local checkout
    at (group, artifact) is preferred regardless of exact version (see
    module docstring), else fetch from Maven Central."""
    local = local_index.get((group, artifact))
    if local is not None:
        return local
    if not group or not artifact or not version or any(c in version for c in "[](),"):
        return None
    return _fetch_remote_pom(group, artifact, version)


def _dependency_management_from_pom(
    pom: dict[str, Any],
    local_index: dict[tuple[str, str], dict[str, Any]],
    visited: frozenset[tuple[str, str, str]],
    depth: int,
) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    """Given an already-parsed POM dict, walk its <parent> chain and merge
    in its own <dependencyManagement> (including BOM imports)."""
    dep_mgmt: dict[tuple[str, str], str] = {}
    properties: dict[str, str] = {}

    parent = pom.get("parent")
    if parent:
        parent_dep_mgmt, parent_props = _effective_dependency_management(
            parent.get("groupId", ""),
            parent.get("artifactId", ""),
            parent.get("version", ""),
            local_index,
            visited,
            depth + 1,
        )
        dep_mgmt.update(parent_dep_mgmt)
        properties.update(parent_props)

    properties.update(pom.get("properties") or {})
    properties["project.version"] = pom.get("version") or ""
    properties["project.groupId"] = pom.get("group_id") or ""
    properties["project.artifactId"] = pom.get("artifact_id") or ""

    for entry in pom.get("dependency_management") or []:
        dep_group = _resolve_property(entry.get("groupId", ""), properties)
        dep_artifact = entry.get("artifactId", "")
        dep_version = _resolve_property(entry.get("version", ""), properties)
        if not dep_group or not dep_artifact:
            continue
        if entry.get("scope") == "import" and entry.get("type") == "pom":
            imported_dep_mgmt, _ = _effective_dependency_management(
                dep_group, dep_artifact, dep_version,
                local_index, visited, depth + 1,
            )
            dep_mgmt.update(imported_dep_mgmt)
        elif dep_version:
            dep_mgmt[(dep_group, dep_artifact)] = dep_version

    return dep_mgmt, properties


def _effective_dependency_management(
    group: str,
    artifact: str,
    version: str,
    local_index: dict[tuple[str, str], dict[str, Any]],
    visited: frozenset[tuple[str, str, str]] = frozenset(),
    depth: int = 0,
) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    """Resolve a *reference* to a Maven coordinate (a <parent> or a BOM
    import) into its effective (dependency_management, properties), walking
    its own <parent> chain in turn. Unreachable/private artifacts are
    skipped, not fatal to the rest of the chain."""
    key = (group, artifact, version)
    if depth > _MAX_POM_DEPTH or key in visited:
        return {}, {}
    if key in _pom_resolution_memo:
        return _pom_resolution_memo[key]

    pom = _resolve_pom_identity(group, artifact, version, local_index)
    if pom is None:
        result: tuple[dict[tuple[str, str], str], dict[str, str]] = ({}, {})
        _pom_resolution_memo[key] = result
        return result

    result = _dependency_management_from_pom(pom, local_index, visited | {key}, depth)
    _pom_resolution_memo[key] = result
    return result


def _from_pom_xml(
    path: Path, local_index: dict[tuple[str, str], dict[str, Any]] | None = None
) -> list[Dependency]:
    """Parse the top-level <dependencies> block of a pom.xml, resolving
    ${property} version references (including the synthetic
    project.version/groupId/artifactId self-references) against
    <properties>, and falling back to the POM's effective
    <dependencyManagement> — walking its <parent> chain and any
    <scope>import</scope> BOM imports — for dependencies that omit an
    explicit <version> entirely."""
    root = DefusedET.fromstring(path.read_text(encoding="utf-8"))
    parsed = _parse_pom_structure(root)
    dep_mgmt, properties = _dependency_management_from_pom(
        parsed, local_index or {}, frozenset(), 0
    )

    deps: list[Dependency] = []
    for el in root:
        if _strip_ns(el.tag) != "dependencies":
            continue
        for dep_el in el:
            if _strip_ns(dep_el.tag) != "dependency":
                continue
            fields = {_strip_ns(c.tag): (c.text or "").strip() for c in dep_el}
            group, artifact = fields.get("groupId", ""), fields.get("artifactId", "")
            if not group or not artifact:
                continue
            version = _resolve_property(fields.get("version", ""), properties)
            if not version:
                version = dep_mgmt.get((group, artifact), "")
            deps.append(Dependency(
                name=f"{group}:{artifact}",
                version_spec=version,
                source_file="pom.xml",
            ))
    return deps


def _from_build_gradle(
    path: Path, catalog: dict[str, tuple[str, str, str]] | None = None
) -> list[Dependency]:
    """Parse declared-dependency coordinates from a Gradle build script.

    Recognises literal 'group:artifact:version' coordinates and, given a
    `catalog` from `_load_version_catalog()`, version-catalog accessors
    (`implementation(libs.guava)`). Variable-interpolated literal
    coordinates (e.g. "$group:$artifact:$version") are still skipped.
    """
    text = path.read_text(encoding="utf-8")
    deps: list[Dependency] = []
    for m in _GRADLE_DEP_RE.finditer(text):
        group, artifact, version = m.group(1), m.group(2), m.group(3)
        deps.append(Dependency(
            name=f"{group}:{artifact}",
            version_spec=version,
            source_file=path.name,
        ))
    if catalog:
        for m in _GRADLE_CATALOG_REF_RE.finditer(text):
            accessor = _normalize_catalog_key(m.group(1))
            hit = catalog.get(accessor)
            if hit:
                group, artifact, version = hit
                deps.append(Dependency(
                    name=f"{group}:{artifact}",
                    version_spec=version,
                    source_file=path.name,
                ))
    return deps


def _normalize_catalog_key(key: str) -> str:
    """Gradle normalizes '-', '_', and '.' in catalog aliases to the same
    dot-separated accessor path (e.g. alias "guava-core" and accessor
    `libs.guava.core` both normalize to "guava.core")."""
    return key.replace("-", ".").replace("_", ".").lower()


def _load_version_catalog(root: Path) -> dict[str, tuple[str, str, str]]:
    """Parse every `*.versions.toml` Gradle version catalog under `root`
    into {normalized_alias: (group, artifact, version)}.

    Supports the two `[libraries]` entry forms Gradle allows: a shorthand
    "group:artifact:version" string, and a table with `module` (or
    `group`/`name`) plus either a literal `version` or a `version.ref`
    pointing into the `[versions]` table.
    """
    catalog: dict[str, tuple[str, str, str]] = {}
    for toml_path in sorted(root.rglob("*.versions.toml")):
        if any(part in _SKIP_DIRS for part in toml_path.parts):
            continue
        try:
            data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
            continue
        versions = data.get("versions") or {}
        libraries = data.get("libraries") or {}
        if not isinstance(libraries, dict):
            continue
        for alias, lib in libraries.items():
            group = artifact = version = ""
            if isinstance(lib, str):
                coords = lib.split(":")
                if len(coords) == 3:
                    group, artifact, version = coords
            elif isinstance(lib, dict):
                module = lib.get("module", "")
                if module and ":" in module:
                    group, artifact = module.split(":", 1)
                else:
                    group, artifact = str(lib.get("group", "")), str(
                        lib.get("name", "")
                    )
                version_spec = lib.get("version")
                if isinstance(version_spec, dict):
                    version = str(versions.get(version_spec.get("ref", ""), ""))
                elif isinstance(version_spec, str):
                    version = version_spec
            if group and artifact:
                catalog[_normalize_catalog_key(str(alias))] = (
                    group,
                    artifact,
                    version,
                )
    return catalog


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


def _resolve_version_java(
    group: str, artifact: str, version_spec: str, project_root: Path | None
) -> str:
    """Resolve installed version from gradle.lockfile, or fall back to spec."""
    if project_root is not None:
        v = _from_gradle_lockfile(group, artifact, project_root)
        if v:
            return v
    clean = version_spec.strip()
    if clean and re.match(r"^\d+(\.\d+)*", clean):
        return clean
    return "0.0.0"


def _from_gradle_lockfile(group: str, artifact: str, root: Path) -> str:
    """Return the resolved version for a coordinate from any gradle.lockfile."""
    prefix = f"{group}:{artifact}:"
    for lock in sorted(root.rglob("gradle.lockfile")):
        if any(part in _SKIP_DIRS for part in lock.parts):
            continue
        try:
            text = lock.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            if line.startswith(prefix):
                version = line[len(prefix):].split("=", 1)[0].strip()
                if version:
                    return version
    return ""


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_java(project_root: Path) -> dict[str, int]:
    """gradle.lockfile does not expose a reverse dependency graph; returns {}."""
    return {}


# ---------------------------------------------------------------------------
# Maven Central Search API client
# ---------------------------------------------------------------------------


def _java_cache_path(coordinate: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", coordinate)
    return CACHE_DIR / f"java_{safe}.json"


def _java_cache_read(coordinate: str) -> dict[str, Any] | None:
    path = _java_cache_path(coordinate)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _java_cache_write(coordinate: str, payload: dict[str, Any]) -> None:
    path = _java_cache_path(coordinate)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _maven_search(group: str, artifact: str, version: str = "") -> dict[str, Any]:
    """Query search.maven.org, retrying with backoff on rate-limit/5xx responses.

    A single scan can fire dozens of these concurrently; Maven Central answers
    a burst with transient 403/429s rather than a real "not found" — retrying
    a couple of times avoids poisoning the cache with a false 0.0.0 result.
    """
    q = f'g:"{group}" AND a:"{artifact}"'
    if version:
        q += f' AND v:"{version}"'
    last_error: requests.RequestException | None = None
    for attempt in range(_MAVEN_SEARCH_MAX_ATTEMPTS):
        is_last = attempt == _MAVEN_SEARCH_MAX_ATTEMPTS - 1
        try:
            r = requests.get(
                "https://search.maven.org/solrsearch/select",
                params={"q": q, "core": "gav", "rows": "1", "wt": "json"},
                headers={"User-Agent": _SCORI_UA},
                timeout=10,
            )
        except requests.RequestException as exc:
            if is_last:
                raise
            last_error = exc
            time.sleep(_MAVEN_SEARCH_BACKOFF_BASE * (2**attempt))
            continue
        if r.status_code in _MAVEN_SEARCH_RETRY_STATUSES and not is_last:
            time.sleep(_MAVEN_SEARCH_BACKOFF_BASE * (2**attempt))
            continue
        r.raise_for_status()
        docs: list[dict[str, Any]] = r.json().get("response", {}).get("docs") or []
        return docs[0] if docs else {}
    if last_error is not None:
        raise last_error
    raise AssertionError("unreachable: loop always returns or raises")


def _fetch_java(group: str, artifact: str) -> dict[str, Any]:
    """Fetch latest-version metadata for a Maven coordinate, with local cache.

    A transient failure (network error, or an HTTP error such as the 403s
    Maven Central's search API returns under heavy concurrent load) is not
    cached — only a genuine, successfully-fetched result is. Otherwise a
    single rate-limited burst run would poison the 1-hour cache with a false
    "latest_version: 0.0.0" for every coordinate it couldn't reach."""
    coordinate = f"{group}:{artifact}"
    cached = _java_cache_read(coordinate)
    if cached is not None:
        return cached

    try:
        doc = _maven_search(group, artifact)
    except (requests.RequestException, ValueError, KeyError):
        return {
            "coordinate": coordinate,
            "latest_version": "0.0.0",
            "latest_timestamp": 0,
        }

    payload: dict[str, Any] = {
        "coordinate": coordinate,
        "latest_version": str(doc.get("v") or "0.0.0"),
        "latest_timestamp": int(doc.get("timestamp") or 0),
    }
    _java_cache_write(coordinate, payload)
    return payload


def _numeric_core(version: str) -> str:
    """Strip Maven qualifiers (-jre, .RELEASE, -SNAPSHOT, .Final, ...) so the
    dotted numeric core can be compared with packaging.version.Version."""
    m = re.match(r"\d+(?:\.\d+)*", version)
    return m.group(0) if m else version


_java_version_time_cache: dict[tuple[str, str], int] = {}


def _java_version_timestamp(group: str, artifact: str, version: str) -> int:
    """Return epoch-ms publish timestamp for a specific coordinate version, or 0."""
    key = (f"{group}:{artifact}".lower(), version)
    if key in _java_version_time_cache:
        return _java_version_time_cache[key]
    ts = 0
    try:
        doc = _maven_search(group, artifact, version)
        ts = int(doc.get("timestamp") or 0)
    except (requests.RequestException, ValueError, KeyError):
        pass
    _java_version_time_cache[key] = ts
    return ts


def _java_months_outdated(group: str, artifact: str, version: str) -> float:
    ts = _java_version_timestamp(group, artifact, version)
    if not ts:
        return 0.0
    published = datetime.fromtimestamp(ts / 1000, tz=UTC)
    return (datetime.now(UTC) - published).days / 30.44


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------


def compute_java(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a Maven (groupId:artifactId) dependency."""
    group, _, artifact = dep["name"].partition(":")
    data = _fetch_java(group, artifact)
    latest = data.get("latest_version") or "0.0.0"
    current = _resolve_version_java(group, artifact, dep["version_spec"], project_root)

    jump: VersionJump
    if current == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(_numeric_core(current), _numeric_core(latest))

    transitive_pts = min(15, 3 * transitive_affected)
    months = (
        _java_months_outdated(group, artifact, current) if current != "0.0.0" else 0.0
    )
    months_pts = min(10, int(months))

    if current not in ("0.0.0", ""):
        cve_current_total, cve_current_w, cwe_ids = _fetch_osv(
            dep["name"], current, ecosystem="Maven"
        )
    else:
        cve_current_total, cve_current_w, cwe_ids = -1, -1, []
    cve_latest_total, cve_latest_w, _ = _fetch_osv(
        dep["name"], latest, ecosystem="Maven"
    )

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    score = min(100, jump_pts + transitive_pts + months_pts + cve_pts)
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
        yanked=False,
        recommendation=recommendation,
        cve_current=cve_current_total,
        cve_latest=cve_latest_total,
        cwe_ids=cwe_ids,
    )
