"""Tests for the GitHub rate-limit hint (friction.py's `_record_if_rate_limited`/
`rate_limit_hit_count`, wired into `scori.__main__.main`'s end-of-run stderr
hint) — added alongside the v2.19.0 dogfooding UX pass: without
`GITHUB_TOKEN`, GitHub's 60/hour unauthenticated limit degrades several
signals to "Unknown" with no explanation; this counts how often that
actually happened so the CLI can say so once per run instead of staying
silent."""

import contextlib
from unittest.mock import MagicMock

import responses as rsps

from scori import friction
from scori.friction import (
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
