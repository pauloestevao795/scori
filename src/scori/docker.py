"""Docker base-image ecosystem adapter for scori (`FROM image:tag` pins).

Thin adapter over the shared friction algorithm:
  - scan_docker()                   discovers FROM image references from
                                     every Dockerfile/Dockerfile.*/*.dockerfile
                                     under the project
  - compute_docker()                returns a FrictionResult using the
                                     public Docker Hub tags API
  - load_transitive_counts_docker() returns {} — a base image has no
                                     reverse-dependency graph to parse

Dependency identity is the image reference exactly as it appears in the
Dockerfile after `ARG` substitution, without its tag/digest (e.g. "node",
"myorg/myimage", "ghcr.io/owner/image") — the same text the writer in
manifest_edit.py matches against to rewrite the line for `--apply`. If the
same image is pinned in multiple Dockerfiles, only the first one found
(files sorted by path) is kept, the same "can't distinguish multiple
instances of one manifest" limitation every other ecosystem already has.

A multi-stage build's `FROM <previous-stage>` (referencing an earlier
`AS <stage>` alias, not a real registry image) is not an external
dependency and is skipped — the alias set is built from each file's own
`AS` clauses, in order, before resolving later `FROM` lines. `scratch` has
no registry entry either and is skipped the same way. A `FROM` whose
`${VAR}`/`$VAR` reference can't be resolved from an earlier `ARG name=value`
in the same file (no default, or set only via a build-time `--build-arg`
scori has no visibility into) is skipped rather than guessed — same
honesty principle as the `"Unknown"` FrictionLabel from v2.5.0.

Only Docker Hub (including unqualified "official" images, which live under
the `library/` namespace) has a free, no-auth tag-listing API — an image
hosted on `ghcr.io`, `gcr.io`, `quay.io`, or any other explicit registry
host can't be resolved at all, and is reported with the `"Unknown"` label
rather than silently miscategorized (same treatment as a non-GitHub-hosted
Swift package, or a private/internal Maven coordinate).

Docker tags are not uniformly semver — "alpine", "slim", "bookworm" are
common, non-comparable suffixes ("flavors"). When the current tag parses as
`<numeric-version><flavor-suffix>` (e.g. "18.2.0", "18", "3.12-slim",
"20-bookworm"), scori compares it against the highest *same-flavor* tag on
the registry to get a real version-jump classification; a tag with no
numeric prefix at all (e.g. "latest", "alpine" with no number) reports
`version_jump = "unknown"`, and `months_outdated` always reflects the
current tag's own `last_updated` timestamp from the registry, regardless of
whether a comparison was possible — never fabricated.

An unpinned reference (no `:tag` at all, i.e. the implicit `:latest`) is
flagged via a synthetic breaking-signal string rather than a fake version
jump — it's a real, qualitative risk ("not reproducible, could resolve to
any future image") that fits the existing `breaking_signals` field exactly,
rather than overloading the unrelated `yanked` boolean.

A digest-pinned reference (`image@sha256:...`, with or without a tag) is
the security-recommended, immutable form — like a SHA-pinned GitHub Action,
it has no semver to compare, so `version_jump` is `"unknown"` for it too,
but its tag's own `last_updated` (when a tag is present alongside the
digest) still drives `months_outdated`. A bare digest with no accompanying
tag has no tag identity to look up at all without an expensive reverse scan
of every tag on the repository, which scori doesn't attempt; it reports
`months_outdated = 0.0` — a documented gap, not a guess.

OSV has no ecosystem for container base images at all (confirmed live: the
query API rejects both "Docker" and "OCI" as invalid ecosystem names), so
`cve_current`/`cve_latest` are always `(0, 0)` — the same honest gap Lua
already has for its own registry. Scorecard and the license-compliance
signal both measure a single source repository or package, neither of
which a container base image reference is, so `scorecard_score` and
`license`/`license_incompatible` are always `None` — not a lookup that
failed, a question that doesn't apply.
"""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

import requests
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionResult, VersionJump
from .friction import CACHE_DIR, CACHE_TTL_SECONDS, _label, _version_jump

_SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".tox", ".nox", "build", "dist", ".eggs",
})

_DOCKERFILE_PATTERNS = ("Dockerfile", "Dockerfile.*", "*.dockerfile", "*.Dockerfile")

_HUB_HOSTS = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})

_FROM_RE = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE
)
_ARG_RE = re.compile(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.+))?\s*$", re.IGNORECASE)
_VAR_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
_TAG_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+){0,2})(.*)$")


# ---------------------------------------------------------------------------
# Dockerfile discovery
# ---------------------------------------------------------------------------


def _iter_dockerfiles(root: Path) -> list[Path]:
    seen: set[Path] = set()
    found: list[Path] = []
    for pattern in _DOCKERFILE_PATTERNS:
        for p in root.rglob(pattern):
            if p in seen or not p.is_file():
                continue
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            seen.add(p)
            found.append(p)
    return found


# ---------------------------------------------------------------------------
# FROM / ARG parsing
# ---------------------------------------------------------------------------


def _substitute(ref: str, args: dict[str, str]) -> str | None:
    """Resolve `${VAR}`/`${VAR:-default}`/`$VAR` using ARGs declared earlier
    in the same file. Returns None if any variable can't be resolved."""
    unresolved = False

    def repl(m: re.Match[str]) -> str:
        nonlocal unresolved
        name = m.group(1) or m.group(3)
        inline_default = m.group(2)
        if name in args:
            return args[name]
        if inline_default is not None:
            return inline_default
        unresolved = True
        return ""

    result = _VAR_RE.sub(repl, ref)
    return None if unresolved else result


def _split_ref(resolved: str) -> tuple[str, str | None, str | None]:
    """Split a fully-resolved image reference into (image, tag, digest),
    without mistaking a registry host's port colon for a tag separator."""
    name_part, sep, digest_part = resolved.partition("@")
    digest = digest_part if sep else None
    if "/" in name_part:
        head, _, last_segment = name_part.rpartition("/")
        if ":" in last_segment:
            repo, tag = last_segment.split(":", 1)
            image = f"{head}/{repo}"
        else:
            image, tag = name_part, None
    elif ":" in name_part:
        image, tag = name_part.split(":", 1)
    else:
        image, tag = name_part, None
    return image, tag, digest


def _parse_dockerfile(text: str) -> list[tuple[str, str | None, str | None]]:
    """Return (image, tag, digest) for every external FROM reference in a
    Dockerfile's text — skipping internal multi-stage references, `scratch`,
    and any FROM with an unresolvable ARG substitution."""
    args: dict[str, str] = {}
    stages: set[str] = set()
    out: list[tuple[str, str | None, str | None]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m_arg = _ARG_RE.match(line)
        if m_arg:
            name, default = m_arg.groups()
            if default is not None:
                args[name] = default.strip().strip("\"'")
            continue
        m_from = _FROM_RE.match(line)
        if not m_from:
            continue
        raw_ref, alias = m_from.groups()
        resolved = _substitute(raw_ref, args)
        if resolved is None:
            if alias:
                stages.add(alias)
            continue
        image, tag, digest = _split_ref(resolved)
        lowered_stages = {s.lower() for s in stages}
        is_internal = image in stages or image.lower() in lowered_stages
        if alias:
            stages.add(alias)
        if is_internal or image == "scratch":
            continue
        out.append((image, tag, digest))
    return out


# ---------------------------------------------------------------------------
# scanner
# ---------------------------------------------------------------------------


def scan_docker(project_path: str | Path) -> list[Dependency]:
    """Discover base-image FROM pins from every Dockerfile under project_path."""
    root = Path(project_path)
    deps: list[Dependency] = []
    seen: set[str] = set()

    for manifest in sorted(_iter_dockerfiles(root)):
        try:
            text = manifest.read_text(encoding="utf-8")
        except OSError:
            continue
        try:
            rel = str(manifest.relative_to(root))
        except ValueError:
            rel = manifest.name
        for image, tag, digest in _parse_dockerfile(text):
            key = image.lower()
            if key in seen:
                continue
            seen.add(key)
            # A bare digest with no accompanying tag (e.g. `FROM
            # image@sha256:...`) leaves the tag part empty rather than
            # defaulting to "latest", which would falsely claim a
            # floating-tag pin for an image that's actually immutably
            # pinned by digest.
            version_spec = f"{tag or ''}@{digest}" if digest else tag or "latest"
            deps.append(
                Dependency(name=image, version_spec=version_spec, source_file=rel)
            )
    return deps


# ---------------------------------------------------------------------------
# registry metadata (Docker Hub, cached on disk)
# ---------------------------------------------------------------------------

_DOCKER_HUB_API = "https://hub.docker.com/v2/repositories"
_MAX_TAG_PAGES = 3


def _split_registry(name_part: str) -> tuple[str | None, str]:
    if "/" not in name_part:
        return None, name_part
    first, rest = name_part.split("/", 1)
    if "." in first or ":" in first or first == "localhost":
        return first, rest
    return None, name_part


def _hub_identity_for(image: str) -> str | None:
    """Return the `namespace/repo` Docker Hub identity for `image`, or None
    when it's hosted on a different registry (ghcr.io, gcr.io, quay.io,
    ...) that scori has no free, no-auth API to query."""
    registry, repo = _split_registry(image)
    if registry is not None and registry not in _HUB_HOSTS:
        return None
    return repo if "/" in repo else f"library/{repo}"


def _docker_cache_path(hub_identity: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", hub_identity.lower())
    return CACHE_DIR / f"docker_{safe}.json"


def _docker_cache_read(hub_identity: str) -> dict[str, Any] | None:
    path = _docker_cache_path(hub_identity)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _docker_cache_write(hub_identity: str, payload: dict[str, Any]) -> None:
    path = _docker_cache_path(hub_identity)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_docker_tags(hub_identity: str) -> dict[str, dict[str, str]] | None:
    """Fetch up to `_MAX_TAG_PAGES` pages of tags for a Docker Hub
    repository, keyed by tag name -> {"last_updated", "digest"}. None means
    the repository doesn't exist on Docker Hub — a real 404 is cached, a
    network error or other failure is not, so a transient hiccup gets
    retried on the next run instead of being remembered as permanent."""
    cached = _docker_cache_read(hub_identity)
    if cached is not None:
        cached_tags = cached.get("tags")
        return (
            cast(dict[str, dict[str, str]], cached_tags)
            if cached_tags is not None
            else None
        )

    tags: dict[str, dict[str, str]] = {}
    url: str | None = f"{_DOCKER_HUB_API}/{hub_identity}/tags?page_size=100"
    page = 0
    try:
        while url and page < _MAX_TAG_PAGES:
            r = requests.get(url, timeout=10)
            if r.status_code == 404:
                _docker_cache_write(hub_identity, {"tags": None})
                return None
            r.raise_for_status()
            data = r.json()
            for result in data.get("results") or []:
                name = result.get("name")
                if name:
                    tags[str(name)] = {
                        "last_updated": str(result.get("last_updated") or ""),
                        "digest": str(result.get("digest") or ""),
                    }
            url = data.get("next")
            page += 1
    except requests.RequestException:
        return None
    _docker_cache_write(hub_identity, {"tags": tags})
    return tags


def _fetch_single_tag(hub_identity: str, tag: str) -> dict[str, str] | None:
    """One extra API call for a tag that wasn't present in the (possibly
    page-truncated) bulk tag list — only used as a fallback, mirroring
    ghactions.py's `_ghactions_commit_date` fallback for the same reason."""
    try:
        r = requests.get(
            f"{_DOCKER_HUB_API}/{hub_identity}/tags/{quote(tag, safe='')}", timeout=10
        )
        if not r.ok:
            return None
        data = r.json()
        return {
            "last_updated": str(data.get("last_updated") or ""),
            "digest": str(data.get("digest") or ""),
        }
    except requests.RequestException:
        return None


def _fetch_tag_digest(image: str, tag: str) -> str | None:
    """Resolve `image:tag`'s current manifest digest, for `--apply`
    write-back preserving a digest pin's style. None if the image isn't a
    resolvable Docker Hub reference or the tag doesn't exist."""
    hub_identity = _hub_identity_for(image)
    if hub_identity is None:
        return None
    info = _fetch_single_tag(hub_identity, tag)
    return (info.get("digest") or None) if info else None


def _docker_months_outdated(last_updated: str) -> float:
    if not last_updated:
        return 0.0
    try:
        ts = datetime.fromisoformat(last_updated.replace("Z", "+00:00"))
        return max(0.0, (datetime.now(UTC) - ts).days / 30.44)
    except (ValueError, TypeError):
        return 0.0


def _parse_tag_version(tag: str) -> tuple[Version, str] | None:
    """Split a tag into (numeric-version, flavor-suffix), e.g.
    "18-bookworm" -> (Version("18"), "-bookworm"), or None if the tag has
    no leading numeric version at all (e.g. "latest", "alpine")."""
    m = _TAG_VERSION_RE.match(tag)
    if not m:
        return None
    try:
        return Version(m.group(1)), m.group(2)
    except InvalidVersion:
        return None


# ---------------------------------------------------------------------------
# compute
# ---------------------------------------------------------------------------

def _unresolved_result(
    image: str, current_tag: str, signals: list[str]
) -> FrictionResult:
    """Shared "couldn't resolve this image at all" result — a non-Docker-Hub
    registry host, or a Docker Hub repository that doesn't exist/is
    unreachable. Mirrors every other ecosystem's "Unknown" treatment for an
    unresolvable latest version (v2.5.0) rather than fabricating a score."""
    label, recommendation = _label(0, latest_resolved=False)
    return FrictionResult(
        name=image,
        current_version=current_tag,
        latest_version="0.0.0",
        score=0,
        label=label,
        version_jump="unknown",
        breaking_signals=signals,
        transitive_affected=0,
        months_outdated=0.0,
        yanked=False,
        recommendation=recommendation,
        cve_current=0,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=None,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )


def compute_docker(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
) -> FrictionResult:
    """Compute FrictionResult for a Dockerfile `FROM` base-image pin."""
    image = dep["name"]
    tag_part, has_at, digest_part = dep["version_spec"].partition("@")
    digest = digest_part if has_at else None
    tag: str | None = tag_part or None  # None only for a bare digest, no tag at all
    current_display = tag if tag is not None else (f"@{digest}" if digest else "latest")

    signals: list[str] = []
    if tag == "latest":
        signals.append(
            "floating `:latest` tag — not reproducible, could resolve to "
            "any future image"
        )

    hub_identity = _hub_identity_for(image)
    if hub_identity is None:
        return _unresolved_result(image, current_display, signals)

    tags = _fetch_docker_tags(hub_identity)
    if tags is None:
        return _unresolved_result(image, current_display, signals)

    lookup_tag = tag or ""
    if lookup_tag in tags:
        current_last_updated = tags[lookup_tag]["last_updated"]
    else:
        # a bare digest with no accompanying tag has no tag identity to
        # look up at all without an expensive reverse scan of every tag on
        # the repository, which scori doesn't attempt — honest 0, not a guess.
        fallback = _fetch_single_tag(hub_identity, lookup_tag) if lookup_tag else None
        current_last_updated = fallback["last_updated"] if fallback else ""
    months = _docker_months_outdated(current_last_updated)

    jump: VersionJump = "unknown"
    jump_pts = 0
    latest_display = current_display
    if digest is None:
        # a digest-pinned reference has no semver to classify, just like a
        # SHA-pinned GitHub Action (v2.6.0) — only compare when unpinned.
        parsed_current = _parse_tag_version(lookup_tag)
        if parsed_current is not None:
            cur_version, flavor = parsed_current
            same_flavor = [
                parsed[0]
                for name in tags
                if (parsed := _parse_tag_version(name)) is not None
                and parsed[1] == flavor
            ]
            if same_flavor:
                best = max(same_flavor)
                latest_display = f"{best}{flavor}"
                jump, jump_pts = _version_jump(str(cur_version), str(best))

    signal_pts = min(20, 4 * len(signals))
    transitive_pts = min(15, 3 * transitive_affected)
    months_pts = min(10, int(months))
    score = min(100, jump_pts + signal_pts + transitive_pts + months_pts)
    label, recommendation = _label(score, latest_resolved=True)

    return FrictionResult(
        name=image,
        current_version=current_display,
        latest_version=latest_display,
        score=score,
        label=label,
        version_jump=jump,
        breaking_signals=signals,
        transitive_affected=transitive_affected,
        months_outdated=months,
        yanked=False,
        recommendation=recommendation,
        cve_current=0,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=None,
        license=None,
        license_incompatible=None,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=None,
        days_since_last_commit=None,
    )


# ---------------------------------------------------------------------------
# transitive dependency counts
# ---------------------------------------------------------------------------


def load_transitive_counts_docker(project_root: Path) -> dict[str, int]:
    """A base image has no reverse-dependency graph; returns {}."""
    return {}
