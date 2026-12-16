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
"""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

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

_LOCKFILE_LINE_RE = re.compile(r"^([^:#=\s]+):([^:#=\s]+):([^=\s]+)=")


# ---------------------------------------------------------------------------
# manifest scanner
# ---------------------------------------------------------------------------


def scan_java(project_path: str | Path) -> list[Dependency]:
    """Discover dependencies from pom.xml and build.gradle(.kts) files."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(root.rglob("pom.xml")):
        if any(part in _SKIP_DIRS for part in manifest.parts):
            continue
        try:
            for dep in _from_pom_xml(manifest):
                key = dep["name"].lower()
                if key not in seen:
                    seen.add(key)
                    deps.append(dep)
        except (OSError, ET.ParseError):
            continue

    for pattern in ("build.gradle", "build.gradle.kts"):
        for manifest in sorted(root.rglob(pattern)):
            if any(part in _SKIP_DIRS for part in manifest.parts):
                continue
            try:
                for dep in _from_build_gradle(manifest):
                    key = dep["name"].lower()
                    if key not in seen:
                        seen.add(key)
                        deps.append(dep)
            except OSError:
                continue
    return deps


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _from_pom_xml(path: Path) -> list[Dependency]:
    """Parse the top-level <dependencies> block of a pom.xml, resolving
    ${property} version references against <properties>."""
    root = ET.fromstring(path.read_text(encoding="utf-8"))

    properties: dict[str, str] = {}
    for el in root:
        if _strip_ns(el.tag) == "properties":
            for child in el:
                properties[_strip_ns(child.tag)] = (child.text or "").strip()

    def resolve(value: str) -> str:
        m = re.fullmatch(r"\$\{([^}]+)\}", value.strip())
        return properties.get(m.group(1), "") if m else value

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
            deps.append(Dependency(
                name=f"{group}:{artifact}",
                version_spec=resolve(fields.get("version", "")),
                source_file="pom.xml",
            ))
    return deps


def _from_build_gradle(path: Path) -> list[Dependency]:
    """Parse declared-dependency coordinates from a Gradle build script.

    Only literal 'group:artifact:version' coordinates are recognised;
    version catalogs and variable-interpolated versions are skipped.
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
    return deps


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
    q = f'g:"{group}" AND a:"{artifact}"'
    if version:
        q += f' AND v:"{version}"'
    r = requests.get(
        "https://search.maven.org/solrsearch/select",
        params={"q": q, "core": "gav", "rows": "1", "wt": "json"},
        headers={"User-Agent": _SCORI_UA},
        timeout=10,
    )
    r.raise_for_status()
    docs: list[dict[str, Any]] = r.json().get("response", {}).get("docs") or []
    return docs[0] if docs else {}


def _fetch_java(group: str, artifact: str) -> dict[str, Any]:
    """Fetch latest-version metadata for a Maven coordinate, with local cache."""
    coordinate = f"{group}:{artifact}"
    cached = _java_cache_read(coordinate)
    if cached is not None:
        return cached

    latest_version = "0.0.0"
    latest_timestamp = 0
    try:
        doc = _maven_search(group, artifact)
        latest_version = str(doc.get("v") or "0.0.0")
        latest_timestamp = int(doc.get("timestamp") or 0)
    except (requests.RequestException, ValueError, KeyError):
        pass

    payload: dict[str, Any] = {
        "coordinate": coordinate,
        "latest_version": latest_version,
        "latest_timestamp": latest_timestamp,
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
        alternatives=[],
    )
