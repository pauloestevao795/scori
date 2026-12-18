"""scori file-issues — file one GitHub issue per above-threshold dependency.

An alternative to `scori fix` (v0.7, which opens a single PR editing
manifests directly): some teams don't want scori touching the codebase at
all — they want a tracked issue per risky dependency instead, routed
through their own triage/assignment process. Unlike `scori fix`'s single
PR bundling every included dependency into one combined table, each
dependency gets its own issue here, since issues are meant to be
independently triaged, assigned, and closed one at a time.

Filtering is "above-threshold" (score >= --threshold), the inverse
direction of `scori fix --max-friction` ("at or below this label" — a
safety ceiling on what's safe to auto-edit). The two commands answer
different questions: fix bounds what's safe to touch automatically; this
flags what's risky enough to need a human to look at it. Reusing
--max-friction's "at or below" semantics here would silently invert the
feature's own purpose, so this command uses the same numeric --threshold
convention `scori check`/`scori friction --ci` already established
instead (default 75, same default as both).

Requires GITHUB_TOKEN (same env var every other GitHub API call in this
project reads) only for --apply; in --dry-run mode (the default) no
network calls are made at all.

Jira is a documented, not-yet-implemented `--tracker jira` option: unlike
GitHub's GITHUB_TOKEN convention, Jira has no universal no-account "just
works" endpoint — base URL, project key, and issue-type all vary per
organization, and guessing at a configuration shape without a real Jira
instance to validate against would risk shipping a half-working
integration. `--tracker jira` errors immediately with a clear message
instead of a guessed implementation.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import requests

from ._types import FrictionResult
from .fix import detect_github_remote

_ISSUE_TITLE_RE = re.compile(
    r"^scori: update (.+) \([A-Za-z]+ friction, score -?\d+\)$"
)


def issue_title(result: FrictionResult) -> str:
    return (
        f"scori: update {result['name']} "
        f"({result['label']} friction, score {result['score']})"
    )


def _signal_lines(result: FrictionResult) -> list[str]:
    """One bullet per signal that actually fired — mirrors the digest
    line's "only show what's actually flagged" principle (v2.17.0) so a
    clean dependency's issue body isn't padded with "False"/"None" noise."""
    lines: list[str] = []
    if result["cve_current"]:
        lines.append(
            f"- **{result['cve_current']} known CVE(s)** in the current version"
        )
    if result["breaking_signals"]:
        for sig in result["breaking_signals"]:
            lines.append(f"- Breaking signal: {sig}")
    if result["months_outdated"] >= 1:
        lines.append(f"- {result['months_outdated']:.0f} month(s) outdated")
    if result["license_incompatible"]:
        lines.append(f"- License incompatible: `{result['license']}`")
    if result["install_script_risk"]:
        signals_text = "; ".join(result["install_script_signals"])
        lines.append(f"- Risky install script: {signals_text}")
    if result["typosquat_risk"]:
        lines.append(f"- Possible typosquat of `{result['typosquat_similar_to']}`")
    if result["scorecard_score"] is not None:
        lines.append(f"- OpenSSF Scorecard: {result['scorecard_score']:.1f}/10")
    if result["active_maintainers"] is not None:
        lines.append(f"- Active maintainers (last 90d): {result['active_maintainers']}")
    if result["days_since_last_commit"] is not None:
        lines.append(f"- Last commit: {result['days_since_last_commit']} day(s) ago")
    return lines


def build_issue_body(result: FrictionResult) -> str:
    signals = _signal_lines(result)
    signal_block = "\n".join(signals) if signals else "- No additional signals flagged."
    return (
        "## scori dependency update\n\n"
        f"**Package:** `{result['name']}`\n"
        f"**Current → latest:** `{result['current_version']}` → "
        f"`{result['latest_version']}`\n"
        f"**Friction score:** {result['score']} ({result['label']})\n"
        f"**Version jump:** {result['version_jump']}\n\n"
        "### Signals\n\n"
        f"{signal_block}\n\n"
        "---\n"
        "_Filed by [scori file-issues](https://github.com/pauloestevao795/scori) "
        "— Software Composition Risk Intelligence_"
    )


def list_open_scori_packages(owner: str, repo: str, token: str) -> set[str]:
    """Package names (lowercased) that already have an open `scori: update
    <package> (...)` issue, so a repeated run skips them instead of piling
    up duplicate issues for the same dependency on every invocation."""
    packages: set[str] = set()
    url: str | None = f"https://api.github.com/repos/{owner}/{repo}/issues"
    params: dict[str, Any] | None = {"state": "open", "per_page": 100}
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    while url:
        r = requests.get(url, headers=headers, params=params, timeout=15)
        if not r.ok:
            raise RuntimeError(f"GitHub API error {r.status_code}: {r.text[:300]}")
        for issue in r.json():
            if "pull_request" in issue:
                continue  # the issues endpoint also returns PRs
            m = _ISSUE_TITLE_RE.match(issue.get("title") or "")
            if m:
                packages.add(m.group(1).strip().lower())
        url = r.links.get("next", {}).get("url")
        params = None  # pagination links already carry every query param
    return packages


def _create_github_issue(
    owner: str, repo: str, token: str, result: FrictionResult
) -> str:
    r = requests.post(
        f"https://api.github.com/repos/{owner}/{repo}/issues",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        json={"title": issue_title(result), "body": build_issue_body(result)},
        timeout=15,
    )
    if not r.ok:
        raise RuntimeError(f"GitHub API error {r.status_code}: {r.text[:300]}")
    return str(r.json().get("html_url", ""))


def file_issues(
    project_root: Path,
    results: list[FrictionResult],
    threshold: int = 75,
    tracker: str = "github",
    dry_run: bool = True,
) -> dict[str, Any]:
    """File one issue per dependency whose score >= threshold.

    Returns a dict with keys: candidates (every above-threshold dependency
    considered), created (issue URLs actually filed), skipped_duplicate
    (package names that already had a matching open issue), dry_run.
    """
    candidates = [r for r in results if r["score"] >= threshold]

    if tracker == "jira":
        raise ValueError(
            "Jira support is not implemented yet — contributions welcome. "
            "Use --tracker github (the default) for now."
        )
    if tracker != "github":
        raise ValueError(f"Unknown tracker: {tracker!r}")

    if dry_run or not candidates:
        return {
            "candidates": candidates,
            "created": [],
            "skipped_duplicate": [],
            "dry_run": True,
        }

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise ValueError(
            "GITHUB_TOKEN is required. Export it or set it in your environment."
        )
    owner_repo = detect_github_remote(project_root)
    if not owner_repo:
        raise ValueError(
            "Could not detect GitHub remote. "
            "Make sure 'origin' points to a GitHub repo."
        )
    owner, repo = owner_repo

    existing = list_open_scori_packages(owner, repo, token)
    created: list[str] = []
    skipped_duplicate: list[str] = []
    for result in candidates:
        if result["name"].lower() in existing:
            skipped_duplicate.append(result["name"])
            continue
        created.append(_create_github_issue(owner, repo, token, result))

    return {
        "candidates": candidates,
        "created": created,
        "skipped_duplicate": skipped_duplicate,
        "dry_run": False,
    }
