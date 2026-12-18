"""Tests for the GitHub rate-limit hint (friction.py's `_record_if_rate_limited`/
`rate_limit_hit_count`, wired into `scori.__main__.main`'s end-of-run stderr
hint) — added alongside the v2.19.0 dogfooding UX pass: without
`GITHUB_TOKEN`, GitHub's 60/hour unauthenticated limit degrades several
signals to "Unknown" with no explanation; this counts how often that
actually happened so the CLI can say so once per run instead of staying
silent."""

import contextlib
import json
from pathlib import Path
from unittest.mock import MagicMock

import responses as rsps

from scori import friction
from scori.__main__ import main
from scori.friction import (
    _cache_path,
    _fetch_active_maintainers,
    _fetch_days_since_last_commit,
    _fetch_github_license,
    _fetch_github_releases,
    _github_license_cache_path,
    _lastcommit_cache_path,
    _maintainers_cache_path,
    _record_if_rate_limited,
    rate_limit_hit_count,
)
from scori.ghactions import _ghactions_commit_date
from scori.php import _fetch_fophp_advisories, _fophp_cache_path


def setup_function() -> None:
    friction._rate_limit_hits = 0


# ---------------------------------------------------------------------------
# _record_if_rate_limited — pure classification logic
# ---------------------------------------------------------------------------


def _response(status: int, headers: dict[str, str]) -> MagicMock:
    r = MagicMock()
    r.status_code = status
    r.headers = headers
    return r


def test_primary_rate_limit_is_counted() -> None:
    _record_if_rate_limited(_response(403, {"X-RateLimit-Remaining": "0"}))
    assert rate_limit_hit_count() == 1


def test_secondary_abuse_limit_is_counted() -> None:
    _record_if_rate_limited(_response(403, {"Retry-After": "30"}))
    assert rate_limit_hit_count() == 1


def test_plain_403_without_rate_limit_headers_is_not_counted() -> None:
    """A real permissions 403 (e.g. a private repo) is not rate limiting —
    must not be miscounted and surfaced as a misleading hint."""
    _record_if_rate_limited(_response(403, {}))
    assert rate_limit_hit_count() == 0


def test_200_is_not_counted() -> None:
    _record_if_rate_limited(_response(200, {"X-RateLimit-Remaining": "59"}))
    assert rate_limit_hit_count() == 0


def test_count_accumulates_across_calls() -> None:
    for _ in range(3):
        _record_if_rate_limited(_response(403, {"X-RateLimit-Remaining": "0"}))
    assert rate_limit_hit_count() == 3


# ---------------------------------------------------------------------------
# Each shared GitHub-fetch function records a rate-limit hit on a real 403
# ---------------------------------------------------------------------------


@rsps.activate
def test_fetch_github_releases_counts_rate_limit() -> None:
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/rl-releases/releases",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )
    with contextlib.suppress(Exception):
        _fetch_github_releases("scori-test", "rl-releases")
    assert rate_limit_hit_count() == 1


@rsps.activate
def test_fetch_active_maintainers_counts_rate_limit() -> None:
    cache_path = _maintainers_cache_path("scori-test/rl-maintainers")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/rl-maintainers/stats/contributors",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )
    try:
        assert _fetch_active_maintainers("scori-test", "rl-maintainers") is None
        assert rate_limit_hit_count() == 1
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_days_since_last_commit_counts_rate_limit() -> None:
    cache_path = _lastcommit_cache_path("scori-test/rl-lastcommit")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/rl-lastcommit/commits",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )
    try:
        assert _fetch_days_since_last_commit("scori-test", "rl-lastcommit") is None
        assert rate_limit_hit_count() == 1
    finally:
        cache_path.unlink(missing_ok=True)


@rsps.activate
def test_fetch_github_license_counts_rate_limit() -> None:
    cache_path = _github_license_cache_path("scori-test/rl-license")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/rl-license/license",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )
    try:
        assert _fetch_github_license("scori-test", "rl-license") is None
        assert rate_limit_hit_count() == 1
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# End-to-end: a real `scori friction` run (network mocked, nothing else)
# actually prints the hint — not just the module counter poked directly.
# ---------------------------------------------------------------------------


@rsps.activate
def test_cmd_friction_end_to_end_prints_hint_from_real_compute_path(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    """Drives the hint through the exact path a live run takes:
    `main()` -> `_cmd_friction_one` -> `compute()` -> `_gather()` ->
    `_fetch_github_releases()`, with only the network mocked (no
    internal function patched) — closes the evidence gap from the
    v2.20.0 UX report, where only the counter and the main() wiring had
    been exercised directly, not a real compute() call hitting a
    rate-limited response."""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    package = "rl-e2e-demo-pkg"
    cache_path = _cache_path(package)
    cache_path.unlink(missing_ok=True)

    rsps.add(
        rsps.GET,
        f"https://pypi.org/pypi/{package}/json",
        json={
            "info": {
                "version": "1.0.0",
                "project_urls": {
                    "Source": "https://github.com/scori-test/rl-e2e-repo"
                },
            }
        },
        status=200,
    )
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/rl-e2e-repo/releases",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )

    (tmp_path / "requirements.txt").write_text(f"{package}==1.0.0\n")
    try:
        rc = main(
            [
                "friction",
                "--path",
                str(tmp_path),
                "--lang",
                "python",
                "--format",
                "json",
            ]
        )
    finally:
        cache_path.unlink(missing_ok=True)

    assert rc == 0
    captured = capsys.readouterr()
    # The hint must land on stderr only — stdout stays valid JSON.
    json.loads(captured.out)
    assert "GITHUB_TOKEN" in captured.err
    assert "1 call(s)" in captured.err


# ---------------------------------------------------------------------------
# Coverage gap found during the v2.20.1 capability showcase: two GitHub call
# sites outside friction.py's four shared fetch functions made their own
# direct `requests.get` calls, uninstrumented — the hint stayed silent even
# with the real unauthenticated quota genuinely exhausted. Both now call
# `_record_if_rate_limited` too.
# ---------------------------------------------------------------------------


@rsps.activate
def test_ghactions_commit_date_counts_rate_limit() -> None:
    import scori.ghactions as gh_module

    gh_module._ghactions_commit_date_cache.pop(
        ("scori-test", "rl-ghactions", "abc123"), None
    )
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/scori-test/rl-ghactions/commits/abc123",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )
    date = _ghactions_commit_date("scori-test", "rl-ghactions", "abc123")
    assert date == ""
    assert rate_limit_hit_count() == 1


@rsps.activate
def test_fetch_fophp_advisories_counts_rate_limit() -> None:
    cache_path = _fophp_cache_path("rl/fophp-demo")
    cache_path.unlink(missing_ok=True)
    rsps.add(
        rsps.GET,
        "https://api.github.com/repos/FriendsOfPHP/security-advisories"
        "/contents/rl/fophp-demo",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
    )
    try:
        assert _fetch_fophp_advisories("rl/fophp-demo") == []
        assert rate_limit_hit_count() == 1
    finally:
        cache_path.unlink(missing_ok=True)
