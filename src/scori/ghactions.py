"""GitHub Actions ecosystem adapter for scori (`uses: owner/repo@ref` pins).

Thin adapter over the shared friction algorithm:
  - scan_ghactions()                   discovers `uses:` pins from every
                                        .github/workflows/*.yml(.yaml) file
  - compute_ghactions()                returns a FrictionResult using the
                                        GitHub Releases API (same source
                                        golang.py and swift.py already use)
  - load_transitive_counts_ghactions() returns {} — workflow YAML has no
                                        reverse-dependency graph

Dependency identity is "owner/repo" (a composite action's subdirectory,
e.g. the `/init` in `github/codeql-action/init@v3`, is dropped — the
version is pinned at the repository level regardless of which subdirectory
is referenced). If the same action is pinned to different refs across
multiple workflow files, only the first one found (files sorted by name)
is kept — the same "can't distinguish multiple instances of one manifest"
limitation every other ecosystem already has for e.g. multiple `pom.xml`.

OSV *does* have a "GitHub Actions" ecosystem (confirmed live — it already
covers the real `tj-actions/changed-files` 2025 supply-chain CVE this
ecosystem was added to catch), but its advisory ranges are typed
"ECOSYSTEM" with no registered version comparator, so OSV's own version
filter silently returns nothing for any version argument (confirmed
empirically — querying a known-affected version returns the same empty
result as a known-fixed one). `_fetch_osv_raw()` is therefore called with
no version filter to get every advisory ever filed against the action, and
applicability to the actual pinned ref is determined client-side by
comparing it against each advisory's `fixed` event with `packaging.version`
instead. A SHA- or branch-pinned ref (not a parseable version) can't be
compared this way, so every known advisory counts as a conservative upper
bound rather than being hidden — unlike every other ecosystem's "-1 means
version unresolved" convention, this isn't a case of not knowing the
version (the exact commit is pinned precisely); it's not knowing whether
that commit predates each fix.

A SHA pin — the security-recommended form, since tags and branches are
mutable and re-taggable, exactly how the 2025 tj-actions/changed-files
incident worked — has no semver to compare against `latest_version`, so
`version_jump` is "unknown" for it; only tag-pinned actions (`@v4`,
`@v4.1.0`) get a real version-jump classification. "Months outdated" is
still computed for a SHA pin via one extra GitHub API call resolving the
ref to its commit date (cached — a commit's date never changes), so a
stale-but-correctly-SHA-pinned action is not incorrectly scored as
friction-free.
"""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionResult, VersionJump
from .friction import (
    CACHE_DIR,
    CACHE_TTL_SECONDS,
    _cvss_weight,
    _fetch_active_maintainers,
    _fetch_days_since_last_commit,
    _fetch_github_changelog,
    _fetch_github_license,
    _fetch_github_releases,
    _fetch_osv_raw,
    _fetch_scorecard_score,
    _gh_headers,
    _label,
    _record_if_rate_limited,
    _scan_breaking,
    _version_jump,
    _vuln_cwe_ids,
)

_USES_RE = re.compile(
    r"^\s*-?\s*uses:\s*['\"]?"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+)"
    r"(?:/[^@'\"\s]*)?@([^\s'\"]+)",
    re.MULTILINE,
)


# ---------------------------------------------------------------------------
# workflow scanner
# ---------------------------------------------------------------------------


def scan_ghactions(project_path: str | Path) -> list[Dependency]:
    """Discover `uses:` action pins from .github/workflows/*.yml(.yaml)."""
    root = Path(project_path)
    workflows_dir = root / ".github" / "workflows"
    deps: list[Dependency] = []
    seen: set[str] = set()
    if not workflows_dir.is_dir():
        return deps

    manifests = sorted(workflows_dir.glob("*.yml")) + sorted(
        workflows_dir.glob("*.yaml")
    )
    for manifest in manifests:
        try:
            text = manifest.read_text(encoding="utf-8")
        except OSError:
            continue
        rel = f".github/workflows/{manifest.name}"
        for m in _USES_RE.finditer(text):
            owner_repo, ref = m.group(1), m.group(2)
            key = owner_repo.lower()
            if key in seen:
                continue
            seen.add(key)
            deps.append(
                Dependency(name=owner_repo, version_spec=ref, source_file=rel)
            )
    return deps


# ---------------------------------------------------------------------------
# registry metadata (GitHub Releases API, cached on disk)
# ---------------------------------------------------------------------------


def _ghactions_cache_path(owner_repo: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", owner_repo)
    return CACHE_DIR / f"ghactions_{safe}.json"


def _ghactions_cache_read(owner_repo: str) -> dict[str, Any] | None:
    path = _ghactions_cache_path(owner_repo)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return dict(json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _ghactions_cache_write(owner_repo: str, payload: dict[str, Any]) -> None:
    path = _ghactions_cache_path(owner_repo)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_ghactions(owner: str, repo: str) -> dict[str, Any]:
    """Fetch release/tag metadata for a GitHub Action, with local cache."""
    owner_repo = f"{owner}/{repo}"
    cached = _ghactions_cache_read(owner_repo)
    if cached is not None:
        return cached

    releases: list[dict[str, Any]] = []
    changelog = ""
    try:
        releases = _fetch_github_releases(owner, repo)
    except requests.RequestException:
        releases = []
    try:
        changelog = _fetch_github_changelog(owner, repo)
    except requests.RequestException:
        changelog = ""

    parsed: list[tuple[Version, dict[str, Any]]] = []
    for rel in releases:
        tag = (rel.get("tag_name") or "").lstrip("v")
        try:
            parsed.append((Version(tag), rel))
        except InvalidVersion:
            continue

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
        "latest_version": latest_version,
        "published_by_version": published_by_version,
        "releases": releases,
        "changelog": changelog,
    }
    _ghactions_cache_write(owner_repo, payload)
    return payload


_ghactions_commit_date_cache: dict[tuple[str, str, str], str] = {}


def _ghactions_commit_date(owner: str, repo: str, ref: str) -> str:
    """Resolve any ref (tag, branch, or SHA) to its commit date via one
    extra GitHub API call — only used when `ref` isn't already a known
    release tag covered by the bulk /releases fetch. Cached in-memory per
    process; a given ref's commit date never changes once set."""
    key = (owner.lower(), repo.lower(), ref)
    if key in _ghactions_commit_date_cache:
        return _ghactions_commit_date_cache[key]
    date = ""
    try:
        r = requests.get(
            f"https://api.github.com/repos/{owner}/{repo}/commits/{ref}",
            headers=_gh_headers(),
            timeout=10,
        )
        _record_if_rate_limited(r)
        if r.ok:
            data = r.json()
            date = str(((data.get("commit") or {}).get("committer") or {}).get(
                "date"
            ) or "")
    except requests.RequestException:
        date = ""
    _ghactions_commit_date_cache[key] = date
    return date


def _ghactions_months_outdated(published: str) -> float:
    if not published:
        return 0.0
    try:
        ts = datetime.fromisoformat(published.rstrip("Z")).replace(tzinfo=UTC)
        return max(0.0, (datetime.now(UTC) - ts).days / 30.44)
    except (ValueError, TypeError):
        return 0.0


# ---------------------------------------------------------------------------
# OSV "GitHub Actions" ecosystem — client-side version applicability
# ---------------------------------------------------------------------------


def _advisory_fixed_versions(vuln: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.append(str(event["fixed"]))
    return fixed


def _version_affected_by(version: Version, vuln: dict[str, Any]) -> bool:
    """Best-effort client-side applicability check using each advisory's
    'fixed' event, since OSV's own version filter doesn't work for this
    ecosystem (see module docstring). No 'fixed' event at all means the
    vulnerability has never been patched, so every version is affected."""
    fixed_versions = _advisory_fixed_versions(vuln)
    if not fixed_versions:
        return True
    for raw in fixed_versions:
        try:
            if version < Version(raw.lstrip("v")):
                return True
        except InvalidVersion:
            continue
    return False


def _ghactions_vuln_counts(
    owner_repo: str, version: Version | None
) -> tuple[int, int, list[str]]:
    """OSV vuln counts for a GitHub Action, filtered client-side by
    `version` when it's a parseable tag; an unfiltered conservative upper
    bound (every advisory ever filed) when it's a SHA/branch ref."""
    vulns = _fetch_osv_raw(owner_repo, "", ecosystem="GitHub Actions")
    if version is None:
        applicable = vulns
    else:
        applicable = [v for v in vulns if _version_affected_by(version, v)]
    weighted = sum(_cvss_weight(v) for v in applicable)
    return len(applicable), weighted, _vuln_cwe_ids(applicable)


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------


def compute_ghactions(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a GitHub Actions `uses:` pin."""
    owner_repo = dep["name"]
    owner, _, repo = owner_repo.partition("/")
    ref = dep["version_spec"]

    data = _fetch_ghactions(owner, repo)
    latest = data.get("latest_version") or "0.0.0"
    published_by_version: dict[str, str] = data.get("published_by_version") or {}
    releases: list[dict[str, Any]] = data.get("releases") or []
    changelog: str = data.get("changelog") or ""
    scorecard_score = _fetch_scorecard_score(owner, repo)
    license_id = _fetch_github_license(owner, repo)
    active_maintainers = _fetch_active_maintainers(owner, repo)
    days_since_last_commit = _fetch_days_since_last_commit(owner, repo)

    tag = ref.lstrip("v")
    current_version: Version | None
    try:
        current_version = Version(tag)
        current_semver = tag
    except InvalidVersion:
        current_version = None
        current_semver = "0.0.0"

    jump: VersionJump
    if current_semver == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current_semver, latest)

    signals = _scan_breaking(releases, current_semver, latest, changelog)
    signal_pts = min(20, 4 * len(signals))
    transitive_pts = min(15, 3 * transitive_affected)

    published = published_by_version.get(tag, "") or _ghactions_commit_date(
        owner, repo, ref
    )
    months = _ghactions_months_outdated(published)
    months_pts = min(10, int(months))

    cve_current_total, cve_current_w, cwe_ids = _ghactions_vuln_counts(
        owner_repo, current_version
    )
    try:
        latest_version_obj: Version | None = (
            Version(latest) if latest != "0.0.0" else None
        )
    except InvalidVersion:
        latest_version_obj = None
    cve_latest_total, cve_latest_w, _ = _ghactions_vuln_counts(
        owner_repo, latest_version_obj
    )

    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    score = min(100, jump_pts + signal_pts + transitive_pts + months_pts + cve_pts)
    if latest == "0.0.0":
        score = 0
    label, recommendation = _label(score, latest_resolved=latest != "0.0.0")

    return FrictionResult(
        name=owner_repo,
        current_version=ref if current_version is None else current_semver,
        latest_version=latest,
        score=score,
        label=label,
        version_jump=jump,
        breaking_signals=signals,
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


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_ghactions(project_root: Path) -> dict[str, int]:
    """Workflow YAML exposes no reverse-dependency graph; returns {}."""
    return {}
