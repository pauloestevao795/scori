"""Friction score computation — the core of scori.

Answers the question: is it worth updating this dependency right now, or does
the migration cost outweigh the risk of not doing it?

Sources (all free, no mandatory auth):
    * https://pypi.org/pypi/{package}/json
    * https://api.github.com/repos/{owner}/{repo}/releases
      (without token: 60 req/h; with env GITHUB_TOKEN: 5000 req/h)
    * https://api.osv.dev/v1/query  (CVE/vulnerability counts per version)

Local cache: ~/.cache/scori/{package}.json (TTL 1h) — path chosen
deliberately for consistent branding with the tool name.

Algorithm (weighted sum, max 100):
    Semantic version jump      — weight 50 (patch=5, minor=25, major=50)
    Breaking signals           — weight 20 (+4 per keyword, max 20)
    Affected transitive deps   — weight 15 (+3 per dep, max 15)
    CVEs fixed by updating     — weight 15 (+3 per fixed CVE, max 15)
    Months outdated            — weight 10 (+1 per month, max 10)
    Current version yanked     — weight 5
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import quote

import requests
from packaging.version import InvalidVersion, Version

from ._types import Dependency, FrictionLabel, FrictionResult, VersionJump
from .typosquat import check_typosquat

CACHE_DIR = Path.home() / ".cache" / "scori"
CACHE_TTL_SECONDS = 60 * 60  # 1 hour

_VENV_CANDIDATES = (".venv", "venv", "env")


def _venv_version(project_root: Path, package: str) -> str | None:
    """Look up the installed version of a package from the project venv."""
    pkg_key = re.sub(r"[-_.]+", "_", package).lower()
    for venv in _VENV_CANDIDATES:
        lib = project_root / venv / "lib"
        if not lib.is_dir():
            continue
        for py_dir in lib.iterdir():
            sp = py_dir / "site-packages"
            if not sp.is_dir():
                continue
            for dist_info in sp.glob("*.dist-info"):
                stem = dist_info.stem  # e.g. "uvicorn-0.46.0"
                idx = stem.rfind("-")
                if idx == -1:
                    continue
                dist_key = re.sub(r"[-_.]+", "_", stem[:idx]).lower()
                if dist_key == pkg_key:
                    return stem[idx + 1 :]
    return None


def _conda_version(package: str) -> str | None:
    """Look up the installed version via `conda list --json`."""
    pkg_key = re.sub(r"[-_.]+", "_", package).lower()
    try:
        out = subprocess.run(
            ["conda", "list", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if out.returncode != 0:
            return None
        for entry in json.loads(out.stdout):
            name_key = re.sub(r"[-_.]+", "_", str(entry.get("name") or "")).lower()
            if name_key == pkg_key:
                ver = str(entry.get("version") or "").strip()
                return ver or None
    except Exception:
        pass
    return None


def _pyenv_version(package: str, project_root: Path) -> str | None:
    """Look up the installed version from the active pyenv Python's site-packages."""
    pkg_key = re.sub(r"[-_.]+", "_", package).lower()
    try:
        root_out = subprocess.run(
            ["pyenv", "root"], capture_output=True, text=True, timeout=5
        )
        if root_out.returncode != 0:
            return None
        pyenv_root = Path(root_out.stdout.strip())
    except Exception:
        return None

    # Read the active python version from .python-version (project-local or global)
    for pv_file in (project_root / ".python-version", Path.home() / ".python-version"):
        if pv_file.exists():
            py_ver = pv_file.read_text().strip().splitlines()[0]
            lib_dir = pyenv_root / "versions" / py_ver / "lib"
            if not lib_dir.is_dir():
                continue
            for py_dir in lib_dir.iterdir():
                sp = py_dir / "site-packages"
                if not sp.is_dir():
                    continue
                for dist_info in sp.glob("*.dist-info"):
                    stem = dist_info.stem
                    idx = stem.rfind("-")
                    if idx == -1:
                        continue
                    dist_key = re.sub(r"[-_.]+", "_", stem[:idx]).lower()
                    if dist_key == pkg_key:
                        return stem[idx + 1 :]
    return None


def _docker_label_version(package: str, docker_image: str | None) -> str | None:
    """Look up the installed version from a Docker image's labels.

    Off by default — only runs when a project opts in via `.scori.toml`'s
    `[resolution] docker_image`, since inspecting an arbitrary image needs
    the Docker CLI/daemon plus a per-dependency label a project's own
    Dockerfile has to stamp explicitly, e.g.:

        LABEL org.scori.pip.requests="2.31.0"

    scori has no way to recover this after the fact for an image that
    doesn't already set it — unlike venv/conda/pyenv, there's no universal
    place inside an arbitrary image to introspect installed versions
    without running it, which this deliberately avoids doing.
    """
    if not docker_image:
        return None
    pkg_key = re.sub(r"[-_.]+", "_", package).lower()
    try:
        out = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Config.Labels}}", docker_image],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if out.returncode != 0:
            return None
        labels = json.loads(out.stdout)
    except Exception:
        return None
    if not isinstance(labels, dict):
        return None
    prefix = "org.scori.pip."
    for key, value in labels.items():
        if not isinstance(key, str) or not key.startswith(prefix):
            continue
        label_key = re.sub(r"[-_.]+", "_", key[len(prefix) :]).lower()
        if label_key == pkg_key:
            text = str(value).strip()
            return text or None
    return None


# In-memory OSV cache: (total_count, weighted_count, cwe_ids).
# weighted_count gives CRITICAL-severity vulnerabilities double weight.
_osv_cache: dict[tuple[str, str, str], tuple[int, int, list[str]]] = {}

# Mapping of CWE ID → OWASP Top 10 2021 category code.
_CWE_TO_OWASP: dict[str, str] = {
    # A01 Broken Access Control
    **dict.fromkeys(["CWE-22", "CWE-284", "CWE-285", "CWE-639", "CWE-863"], "A01"),
    # A02 Cryptographic Failures
    **dict.fromkeys(["CWE-310", "CWE-319", "CWE-326", "CWE-327", "CWE-330"], "A02"),
    # A03 Injection
    **dict.fromkeys(
        ["CWE-20", "CWE-74", "CWE-77", "CWE-78", "CWE-79", "CWE-89"], "A03"
    ),  # noqa: E501
    # A04 Insecure Design
    **dict.fromkeys(["CWE-73", "CWE-183", "CWE-209", "CWE-434", "CWE-94"], "A04"),
    # A05 Security Misconfiguration
    **dict.fromkeys(["CWE-16", "CWE-116", "CWE-601", "CWE-611"], "A05"),
    # A07 Authentication Failures
    **dict.fromkeys(["CWE-287", "CWE-295", "CWE-306", "CWE-521", "CWE-759"], "A07"),
    # A08 Software and Data Integrity Failures
    **dict.fromkeys(["CWE-494", "CWE-502", "CWE-829"], "A08"),
    # A09 Logging and Monitoring Failures
    **dict.fromkeys(["CWE-117", "CWE-223", "CWE-532", "CWE-778"], "A09"),
    # A10 Server-Side Request Forgery
    **dict.fromkeys(["CWE-918"], "A10"),
}


def _cvss_weight(vuln: dict[str, Any]) -> int:
    """Return score weight for a single vulnerability: 2 for CRITICAL, 1 otherwise."""
    db_sev = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if db_sev == "CRITICAL":
        return 2
    return 1


def _vuln_cwe_ids(vulns: list[dict[str, Any]]) -> list[str]:
    """Collect unique CWE IDs across all returned vulnerabilities."""
    seen: set[str] = set()
    result: list[str] = []
    for v in vulns:
        for cwe in (v.get("database_specific") or {}).get("cwe_ids") or []:
            cwe_str = str(cwe)
            if cwe_str not in seen:
                seen.add(cwe_str)
                result.append(cwe_str)
    return result


def _vuln_ids(vulns: list[dict[str, Any]]) -> set[str]:
    """Collect the OSV id plus every alias (e.g. CVE-/GHSA- ids), uppercased.

    Lets a caller cross-reference a second advisory source without double
    counting a vulnerability OSV already reports under a different id.
    """
    ids: set[str] = set()
    for v in vulns:
        if v.get("id"):
            ids.add(str(v["id"]).upper())
        for alias in v.get("aliases") or []:
            ids.add(str(alias).upper())
    return ids


_osv_raw_cache: dict[tuple[str, str, str], list[dict[str, Any]]] = {}


def _fetch_osv_raw(
    package: str, version: str, ecosystem: str = "PyPI"
) -> list[dict[str, Any]]:
    """Return the raw OSV `vulns` list for a package/version, with cache."""
    key = (package.lower(), version, ecosystem)
    if key in _osv_raw_cache:
        return _osv_raw_cache[key]
    try:
        r = requests.post(
            "https://api.osv.dev/v1/query",
            json={
                "version": version,
                "package": {"name": package, "ecosystem": ecosystem},
            },
            timeout=10,
        )
        vulns: list[dict[str, Any]] = r.json().get("vulns") or [] if r.ok else []
    except requests.RequestException:
        vulns = []
    _osv_raw_cache[key] = vulns
    return vulns


def _fetch_osv(
    package: str, version: str, ecosystem: str = "PyPI"
) -> tuple[int, int, list[str]]:
    """Return (total_count, weighted_count, cwe_ids) via the OSV API.

    weighted_count: CRITICAL-severity vulnerabilities count double so the
    friction score responds more strongly to high-severity findings.
    cwe_ids: unique CWE weakness identifiers across all returned vulns.
    ecosystem: OSV ecosystem name (e.g. "PyPI", "npm", "Go", "Maven").
    """
    key = (package.lower(), version, ecosystem)
    if key in _osv_cache:
        return _osv_cache[key]
    vulns = _fetch_osv_raw(package, version, ecosystem)
    result = (len(vulns), sum(_cvss_weight(v) for v in vulns), _vuln_cwe_ids(vulns))
    _osv_cache[key] = result
    return result


def _fetch_osv_count(package: str, version: str) -> int:
    """Return total vulnerability count (backward-compatible wrapper)."""
    total, _, _ = _fetch_osv(package, version)
    return total


BREAKING_KEYWORDS = [
    "breaking",
    "removed",
    "deprecated",
    "incompatible",
    "migration",
    "dropped",
    "no longer",
    "requires now",
    "changed behavior",
]

# ------------------------------ cache ------------------------------


def _cache_path(package: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", package)
    return CACHE_DIR / f"{safe}.json"


def _cache_read(package: str) -> dict[str, Any] | None:
    path = _cache_path(package)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _cache_write(package: str, payload: dict[str, Any]) -> None:
    path = _cache_path(package)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


# ------------------------------ HTTP ------------------------------


def _gh_headers() -> dict[str, str]:
    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


_rate_limit_hits = 0


def _record_if_rate_limited(response: requests.Response) -> None:
    """Count a GitHub REST API call refused for being rate-limited (not a
    real 404/permissions/network error) so the CLI can print one
    aggregated hint after a run instead of silently turning every signal
    into "Unknown" with no explanation of why. GitHub's documented way to
    tell a rate-limit 403 apart from a plain permissions 403: the primary
    rate limit always sets `X-RateLimit-Remaining: 0`; the secondary
    (abuse) limit sets `Retry-After` instead."""
    global _rate_limit_hits
    if response.status_code == 403 and (
        response.headers.get("X-RateLimit-Remaining") == "0"
        or "Retry-After" in response.headers
    ):
        _rate_limit_hits += 1


def rate_limit_hit_count() -> int:
    """GitHub REST API calls refused as rate-limited so far in this
    process. Module-level and never reset mid-process — fine since scori
    is a one-shot CLI, one process per run."""
    return _rate_limit_hits


def _fetch_pypi(package: str) -> dict[str, Any]:
    url = f"https://pypi.org/pypi/{quote(package, safe='')}/json"
    r = requests.get(url, timeout=10)
    r.raise_for_status()
    return cast(dict[str, Any], r.json())


def _fetch_github_releases(owner: str, repo: str) -> list[dict[str, Any]]:
    url = f"https://api.github.com/repos/{owner}/{repo}/releases"
    r = requests.get(url, headers=_gh_headers(), timeout=10)
    _record_if_rate_limited(r)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return cast(list[dict[str, Any]], r.json())


def _fetch_github_changelog(owner: str, repo: str) -> str:
    """Fetch raw CHANGELOG.md from the default branch; return '' on any error."""
    for filename in ("CHANGELOG.md", "CHANGES.md", "HISTORY.md", "CHANGELOG.rst"):
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{filename}"
        try:
            r = requests.get(url, headers=_gh_headers(), timeout=10)
            if r.ok and r.text.strip():
                return r.text
        except requests.RequestException:
            pass
    return ""


_SCORECARD_API_BASE = "https://api.securityscorecards.dev/projects/github.com"


def _scorecard_cache_path(owner_repo: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", owner_repo.lower())
    return CACHE_DIR / f"scorecard_{safe}.json"


def _scorecard_cache_read(owner_repo: str) -> dict[str, Any] | None:
    path = _scorecard_cache_path(owner_repo)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _scorecard_cache_write(owner_repo: str, payload: dict[str, Any]) -> None:
    path = _scorecard_cache_path(owner_repo)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_scorecard_score(owner: str, repo: str) -> float | None:
    """OpenSSF Scorecard's overall 0-10 project health score
    (https://securityscorecards.dev) for a GitHub-hosted dependency —
    maintenance activity, code review practice, branch protection, and
    more, aggregated into one number by a signal scori doesn't compute
    itself. None when the project hasn't been scanned by Scorecard's own
    crawler (common for smaller packages — not an error) or the API is
    unreachable. Deliberately never factored into the 0-100 friction
    score: it's a supplementary signal shown alongside the score, not
    merged into it, so a missing value can never fabricate risk for a
    dependency scori simply has no data for."""
    owner_repo = f"{owner}/{repo}"
    cached = _scorecard_cache_read(owner_repo)
    if cached is not None:
        score = cached.get("score")
        return float(score) if score is not None else None

    try:
        r = requests.get(f"{_SCORECARD_API_BASE}/{owner}/{repo}", timeout=10)
    except requests.RequestException:
        return None
    if r.status_code == 404:
        _scorecard_cache_write(owner_repo, {"score": None})
        return None
    if not r.ok:
        return None
    try:
        score = r.json().get("score")
    except ValueError:
        return None
    score_val = float(score) if isinstance(score, (int, float)) else None
    _scorecard_cache_write(owner_repo, {"score": score_val})
    return score_val


_GITHUB_REPOS_API_BASE = "https://api.github.com/repos"


def _maintainers_cache_path(owner_repo: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", owner_repo.lower())
    return CACHE_DIR / f"maintainers_{safe}.json"


def _maintainers_cache_read(owner_repo: str) -> dict[str, Any] | None:
    path = _maintainers_cache_path(owner_repo)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _maintainers_cache_write(owner_repo: str, payload: dict[str, Any]) -> None:
    path = _maintainers_cache_path(owner_repo)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_active_maintainers(owner: str, repo: str) -> int | None:
    """Number of contributors with at least one commit in the last 90 days
    — a simple, defensible bus-factor proxy via GitHub's per-contributor
    weekly commit-activity stats (`/stats/contributors`). Distinct from
    `scorecard_score`: Scorecard measures project hygiene (branch
    protection, fuzzing, pinned CI, ...), not "how many people are still
    actually showing up." GitHub computes this endpoint's data
    asynchronously and returns `202 Accepted` with an empty body on a
    repo's first-ever request while it does so — treated the same as any
    other "not yet available" result (None) and deliberately NOT cached,
    so a later run can get a real answer once GitHub finishes computing
    it, same "don't cache transient failures" principle as every fetch in
    this project since v2.1.0/v2.5.0/v2.8.0/v2.9.0. A real `404` (no such
    repo) and a real `200` (including zero active contributors) are both
    cached, since those are facts, not transient hiccups."""
    owner_repo = f"{owner}/{repo}"
    cached = _maintainers_cache_read(owner_repo)
    if cached is not None:
        count = cached.get("active_maintainers")
        return int(count) if count is not None else None

    try:
        r = requests.get(
            f"{_GITHUB_REPOS_API_BASE}/{owner}/{repo}/stats/contributors",
            headers=_gh_headers(),
            timeout=10,
        )
    except requests.RequestException:
        return None
    _record_if_rate_limited(r)
    if r.status_code == 202:
        return None  # GitHub is still computing stats for this repo
    if r.status_code == 404:
        _maintainers_cache_write(owner_repo, {"active_maintainers": None})
        return None
    if not r.ok:
        return None
    try:
        contributors = r.json()
    except ValueError:
        return None
    if not isinstance(contributors, list):
        return None

    cutoff = time.time() - 90 * 86400

    def _active_since_cutoff(contributor: Any) -> bool:
        if not isinstance(contributor, dict):
            return False
        return any(
            isinstance(week, dict)
            and week.get("c", 0) > 0
            and week.get("w", 0) >= cutoff
            for week in contributor.get("weeks") or []
        )

    active = sum(1 for contributor in contributors if _active_since_cutoff(contributor))
    _maintainers_cache_write(owner_repo, {"active_maintainers": active})
    return active


def _lastcommit_cache_path(owner_repo: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", owner_repo.lower())
    return CACHE_DIR / f"lastcommit_{safe}.json"


def _lastcommit_cache_read(owner_repo: str) -> dict[str, Any] | None:
    path = _lastcommit_cache_path(owner_repo)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _lastcommit_cache_write(owner_repo: str, payload: dict[str, Any]) -> None:
    path = _lastcommit_cache_path(owner_repo)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_days_since_last_commit(owner: str, repo: str) -> int | None:
    """Age in days of the default branch's newest commit — much cheaper
    than the full contributor-stats endpoint above (a single commits
    request capped to one result), and a useful signal on its own: a
    project with several "active" contributors by the 90-day window above
    but whose newest commit is still over a year old tells a different
    story than the count alone."""
    owner_repo = f"{owner}/{repo}"
    cached = _lastcommit_cache_read(owner_repo)
    if cached is not None:
        days = cached.get("days_since_last_commit")
        return int(days) if days is not None else None

    try:
        r = requests.get(
            f"{_GITHUB_REPOS_API_BASE}/{owner}/{repo}/commits",
            headers=_gh_headers(),
            params={"per_page": 1},
            timeout=10,
        )
    except requests.RequestException:
        return None
    _record_if_rate_limited(r)
    if r.status_code == 404:
        _lastcommit_cache_write(owner_repo, {"days_since_last_commit": None})
        return None
    if not r.ok:
        return None
    try:
        commits = r.json()
    except ValueError:
        return None
    if not isinstance(commits, list) or not commits:
        return None
    latest_commit = commits[0]
    commit_info = (
        (latest_commit.get("commit") or {}) if isinstance(latest_commit, dict) else {}
    )
    date_str = (commit_info.get("committer") or {}).get("date") or (
        commit_info.get("author") or {}
    ).get("date")
    if not date_str:
        return None
    try:
        commit_date = datetime.fromisoformat(str(date_str).replace("Z", "+00:00"))
    except ValueError:
        return None
    days = max(0, (datetime.now(UTC) - commit_date).days)
    _lastcommit_cache_write(owner_repo, {"days_since_last_commit": days})
    return days


_GITHUB_LICENSE_API_BASE = "https://api.github.com/repos"

# Matches a PyPI trove classifier's license suffix, e.g. "License :: OSI
# Approved :: MIT License" -> "MIT License".
_PYPI_LICENSE_CLASSIFIER_RE = re.compile(r"^License :: (?:OSI Approved :: )?(.+)$")
_PYPI_LICENSE_CLASSIFIER_SKIP = {"OSI Approved", "Other/Proprietary License"}


def _pypi_license(pypi: dict[str, Any]) -> str | None:
    """Return a license identifier for a PyPI package.

    PyPI's own `info.license` field is notoriously unreliable (often empty,
    or a full license *text* dump rather than an identifier), so a trove
    classifier is preferred whenever one is present. Reflects whichever
    version PyPI's project JSON currently considers "latest" — not a
    per-version lookup, since trove classifiers aren't exposed per release.
    """
    info = pypi.get("info") or {}
    for classifier in info.get("classifiers") or []:
        m = _PYPI_LICENSE_CLASSIFIER_RE.match(str(classifier))
        if m:
            label = m.group(1).strip()
            if label and label not in _PYPI_LICENSE_CLASSIFIER_SKIP:
                return label
    raw = str(info.get("license") or "").strip()
    return raw or None


def _pypi_install_script_risk(
    pypi: dict[str, Any], current: str
) -> tuple[bool | None, list[str]]:
    """Whether installing the current version runs arbitrary code.

    A published `bdist_wheel` is installed verbatim — no code runs. A
    version published *only* as an sdist forces pip to invoke the
    package's build backend locally (classically `setup.py build`, which
    can execute anything) to produce a wheel before installing it. This is
    the honest, checkable distinction scori can make from data it already
    fetches — not an attempt to actually inspect `setup.py` content (which
    would require downloading and parsing the sdist) or to assume a
    `pyproject.toml`-declared backend is automatically safe (a build
    backend can run arbitrary code regardless of which file declares it).
    `None` means scori has no release file list to check against at all
    (current version unresolved, or not found in PyPI's own release
    metadata) — not a claim that the package is safe.
    """
    if current == "0.0.0":
        return None, []
    rels = (pypi.get("releases") or {}).get(current) or []
    if not rels:
        return None, []
    if any(r.get("packagetype") == "bdist_wheel" for r in rels):
        return False, []
    return True, [
        "no prebuilt wheel for the current version — installs from sdist, "
        "running the package's build backend"
    ]


def _github_license_cache_path(owner_repo: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", owner_repo.lower())
    return CACHE_DIR / f"ghlicense_{safe}.json"


def _github_license_cache_read(owner_repo: str) -> dict[str, Any] | None:
    path = _github_license_cache_path(owner_repo)
    if not path.exists():
        return None
    if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
        return None
    try:
        return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError:
        return None


def _github_license_cache_write(owner_repo: str, payload: dict[str, Any]) -> None:
    path = _github_license_cache_path(owner_repo)
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)


def _fetch_github_license(owner: str, repo: str) -> str | None:
    """Return the SPDX id GitHub's own license detector picked for a
    github.com-hosted repository, or None when GitHub hasn't detected one
    (no LICENSE file, or an unrecognized license text — not an error) or
    the API is unreachable. Shared by every ecosystem that already
    resolves a GitHub owner/repo for breaking-signal or Scorecard lookups
    (Go, Swift, GitHub Actions) rather than each adapter re-implementing
    its own fetch+cache."""
    owner_repo = f"{owner}/{repo}"
    cached = _github_license_cache_read(owner_repo)
    if cached is not None:
        spdx_id = cached.get("spdx_id")
        return str(spdx_id) if spdx_id else None

    try:
        r = requests.get(
            f"{_GITHUB_LICENSE_API_BASE}/{owner}/{repo}/license",
            headers=_gh_headers(),
            timeout=10,
        )
    except requests.RequestException:
        return None
    _record_if_rate_limited(r)
    if r.status_code == 404:
        _github_license_cache_write(owner_repo, {"spdx_id": None})
        return None
    if not r.ok:
        return None
    try:
        spdx_id = (r.json().get("license") or {}).get("spdx_id")
    except ValueError:
        return None
    spdx_id = str(spdx_id) if spdx_id and spdx_id != "NOASSERTION" else None
    _github_license_cache_write(owner_repo, {"spdx_id": spdx_id})
    return spdx_id


def _extract_owner_repo(pypi: dict[str, Any]) -> tuple[str, str] | None:
    urls = (pypi.get("info") or {}).get("project_urls") or {}
    for value in urls.values():
        if not isinstance(value, str):
            continue
        m = re.search(r"github\.com/([^/]+)/([^/#?]+)", value)
        if m:
            return m.group(1), m.group(2).removesuffix(".git")
    return None


def _gather(package: str) -> dict[str, Any]:
    """Fetch PyPI + GitHub releases + CHANGELOG.md, with local cache."""
    cached = _cache_read(package)
    if cached is not None:
        return cached
    try:
        pypi = _fetch_pypi(package)
    except requests.RequestException:
        # Registry unreachable — return empty payload; not cached so next run retries
        return {"pypi": {}, "releases": [], "changelog": "", "_unavailable": True}
    owner_repo = _extract_owner_repo(pypi)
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
    payload: dict[str, Any] = {
        "pypi": pypi,
        "releases": releases,
        "changelog": changelog,
        "owner_repo": owner_repo,
    }
    _cache_write(package, payload)
    return payload


# ------------------------------ manifest parsing ------------------------------


def _find_balanced(text: str, start: int, open_ch: str, close_ch: str) -> str | None:
    """Return text[start:end+1] where end is the index closing the bracket
    opened at text[start], or None if unbalanced."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


# ------------------------------ score ------------------------------


def _version_jump(current: str, latest: str) -> tuple[VersionJump, int]:
    try:
        cv = Version(current)
        lv = Version(latest)
    except InvalidVersion:
        return "unknown", 0
    if (cv.major, cv.minor, cv.micro) == (lv.major, lv.minor, lv.micro):
        return "patch", 0
    if cv.major != lv.major:
        return "major", 50
    if cv.minor != lv.minor:
        return "minor", 25
    return "patch", 5


def _scan_breaking(
    releases: list[dict[str, Any]],
    current: str,
    latest: str,
    changelog: str = "",
) -> list[str]:
    """Search release notes and CHANGELOG.md for breaking change signals.

    Scans releases and CHANGELOG sections between current (exclusive) and
    latest (inclusive). Also detects BREAKING CHANGE: Conventional Commit
    footers anywhere in the changelog text for the relevant version range.
    """
    try:
        cv = Version(current)
        lv = Version(latest)
    except InvalidVersion:
        return []
    signals: list[str] = []

    # --- GitHub release notes ---
    for rel in releases:
        tag = (rel.get("tag_name") or "").lstrip("v")
        body = rel.get("body") or ""
        try:
            v = Version(tag)
        except InvalidVersion:
            continue
        if not (cv < v <= lv):
            continue
        body_low = body.lower()
        for kw in BREAKING_KEYWORDS:
            if kw in body_low:
                signals.append(f"'{kw}' in {tag} release notes")
        if "breaking change:" in body_low:
            signals.append(f"BREAKING CHANGE footer in {tag} release notes")

    # --- CHANGELOG.md ---
    if changelog:
        # Extract the portion of the CHANGELOG between current and latest.
        # Strategy: find section headers that look like version numbers and
        # collect text for versions in the (current, latest] range.
        section_re = re.compile(
            r"^#{1,3}\s+(?:v?(\d+\.\d+[\w.\-]*)|\[v?(\d+\.\d+[\w.\-]*)\])",
            re.MULTILINE,
        )
        sections: list[tuple[Version, int]] = []
        for m in section_re.finditer(changelog):
            raw = m.group(1) or m.group(2)
            try:
                sections.append((Version(raw), m.start()))
            except InvalidVersion:
                continue
        sections.sort(key=lambda x: x[0], reverse=True)

        for i, (sv, start) in enumerate(sections):
            if not (cv < sv <= lv):
                continue
            end = sections[i + 1][1] if i + 1 < len(sections) else len(changelog)
            chunk = changelog[start:end].lower()
            for kw in BREAKING_KEYWORDS:
                if kw in chunk:
                    signals.append(f"'{kw}' in CHANGELOG {sv}")
            if "breaking change:" in chunk:
                signals.append(f"BREAKING CHANGE footer in CHANGELOG {sv}")

    return signals


def _months_outdated(pypi: dict[str, Any], current: str) -> float:
    rels = (pypi.get("releases") or {}).get(current) or []
    key = "upload_time_iso_8601"
    uploads = [r.get(key) for r in rels if r.get(key)]
    if not uploads:
        return 0.0
    ts = min(uploads)
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    delta = datetime.now(UTC) - dt
    return round(delta.days / 30.0, 1)


def _is_yanked(pypi: dict[str, Any], current: str) -> bool:
    rels = (pypi.get("releases") or {}).get(current) or []
    return any(bool(r.get("yanked")) for r in rels)


def _label(score: int, latest_resolved: bool = True) -> tuple[FrictionLabel, str]:
    """Map a computed score to a label, unless the latest version couldn't
    be resolved from the registry at all (e.g. a private/internal package
    not in the public index) — in that case the score is not a real
    assessment of update risk, just an artifact of missing data, so it's
    always reported as "Unknown" regardless of its numeric value."""
    if not latest_resolved:
        return (
            "Unknown",
            "Could not resolve the latest version from the public registry "
            "— possibly a private/internal package, or the registry is "
            "unreachable right now",
        )
    if score <= 25:
        return "Low", "Safe to update"
    if score <= 50:
        return "Medium", "Update with tests"
    if score <= 75:
        return "High", "Update in isolated branch"
    return "Critical", "Manual migration required — review CHANGELOG before updating"


def _current_version_from_spec(
    spec: str,
    package: str | None = None,
    project_root: Path | None = None,
    docker_image: str | None = None,
) -> str:
    """Best-effort: resolve the current installed version of a dependency.

    Priority:
      1. Venv inspection (actual installed version, most accurate)
      2. conda / pyenv environment inspection
      3. Docker image label (opt-in via `.scori.toml`, off by default)
      4. Pinned version extracted from the specifier (e.g. ==2.31.0)
      5. Lower bound from a range specifier (e.g. >=2.31 → 2.31)
      6. "0.0.0" when nothing is resolvable
    """
    if package and project_root:
        installed = (
            _venv_version(project_root, package)
            or _conda_version(package)
            or _pyenv_version(package, project_root)
            or _docker_label_version(package, docker_image)
        )
        if installed:
            return installed
    if not spec:
        return "0.0.0"
    m = re.search(r"(\d[\w.\-+]*)", spec)
    return m.group(1) if m else "0.0.0"


def compute(
    dep: Dependency,
    transitive_affected: int = 0,
    project_root: Path | None = None,
    stub_diff: bool = False,
    docker_image: str | None = None,
) -> FrictionResult:
    """Compute the FrictionResult for a dependency."""
    data = _gather(dep["name"])
    typosquat_risk, typosquat_similar_to = check_typosquat(dep["name"], "python")

    if data.get("_unavailable"):
        current = _current_version_from_spec(
            dep["version_spec"], dep["name"], project_root, docker_image
        )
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

    pypi: dict[str, Any] = data["pypi"]
    releases: list[dict[str, Any]] = data["releases"]
    changelog: str = data.get("changelog") or ""
    owner_repo = data.get("owner_repo")
    scorecard_score = _fetch_scorecard_score(*owner_repo) if owner_repo else None
    active_maintainers = _fetch_active_maintainers(*owner_repo) if owner_repo else None
    days_since_last_commit = (
        _fetch_days_since_last_commit(*owner_repo) if owner_repo else None
    )

    latest = (pypi.get("info") or {}).get("version") or "0.0.0"
    current = _current_version_from_spec(
        dep["version_spec"], dep["name"], project_root, docker_image
    )

    # Skip version-jump scoring when either side is unknown — comparing
    # "0.0.0" against any real version always produces a major jump and
    # inflates the score, whether it's the installed version that's
    # unresolved or the registry lookup for "latest" that failed (e.g. a
    # private/internal package not in the public index).
    jump: VersionJump
    if current == "0.0.0" or latest == "0.0.0":
        jump, jump_pts = "unknown", 0
    else:
        jump, jump_pts = _version_jump(current, latest)
    signals = _scan_breaking(releases, current, latest, changelog)
    if stub_diff:
        from .stubdiff import stub_signals

        signals = signals + stub_signals(dep["name"], current, latest)
    signal_pts = min(20, 4 * len(signals))
    transitive_pts = min(15, 3 * transitive_affected)
    months = _months_outdated(pypi, current)
    months_pts = min(10, int(months))
    yanked = _is_yanked(pypi, current)
    yanked_pts = 5 if yanked else 0

    if current != "0.0.0":
        cve_current_total, cve_current_w, cwe_ids_current = _fetch_osv(
            dep["name"], current
        )
    else:
        cve_current_total, cve_current_w, cwe_ids_current = -1, -1, []
    cve_latest_total, cve_latest_w, cwe_ids_latest = _fetch_osv(dep["name"], latest)

    # Use the current version's CWEs (what the project is exposed to right now)
    cwe_ids = cwe_ids_current if cwe_ids_current else cwe_ids_latest

    # Vuln points: use weighted counts so CRITICAL vulns push the score harder.
    # Only count vulnerabilities that updating would actually fix.
    fixed_weighted = max(0, cve_current_w - cve_latest_w) if cve_current_w > 0 else 0
    cve_pts = min(15, fixed_weighted * 3)

    score = min(
        100, jump_pts + signal_pts + transitive_pts + months_pts + yanked_pts + cve_pts
    )
    if latest == "0.0.0":
        score = 0
    label, recommendation = _label(score, latest_resolved=latest != "0.0.0")
    install_script_risk, install_script_signals = _pypi_install_script_risk(
        pypi, current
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
        yanked=yanked,
        recommendation=recommendation,
        cve_current=cve_current_total,
        cve_latest=cve_latest_total,
        cwe_ids=cwe_ids,
        scorecard_score=scorecard_score,
        license=_pypi_license(pypi),
        license_incompatible=None,
        install_script_risk=install_script_risk,
        install_script_signals=install_script_signals,
        typosquat_risk=typosquat_risk,
        typosquat_similar_to=typosquat_similar_to,
        active_maintainers=active_maintainers,
        days_since_last_commit=days_since_last_commit,
    )
