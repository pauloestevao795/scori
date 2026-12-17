"""Tests for HTML report generation — guards against stored XSS via untrusted
package names/versions (fixed in v1.2.5: both builders now html.escape() every
field sourced from manifest parsing or registry responses)."""

from __future__ import annotations

from scori.__main__ import _build_rich_html, _format_html
from scori._types import FrictionResult

_XSS_PAYLOAD = "<script>alert(1)</script>"


def _result(**overrides: object) -> FrictionResult:
    base: FrictionResult = {
        "name": "safe-pkg",
        "current_version": "1.0.0",
        "latest_version": "1.0.0",
        "score": 0,
        "label": "Low",
        "version_jump": "patch",
        "breaking_signals": [],
        "transitive_affected": 0,
        "months_outdated": 0.0,
        "yanked": False,
        "recommendation": "Safe to update",
        "cve_current": 0,
        "cve_latest": 0,
        "cwe_ids": [],
    }
    base.update(overrides)  # type: ignore[typeddict-item]
    return base


def test_format_html_escapes_malicious_name() -> None:
    results = [_result(name=_XSS_PAYLOAD)]
    out = _format_html(results)
    assert _XSS_PAYLOAD not in out
    assert "&lt;script&gt;" in out


def test_format_html_escapes_malicious_version() -> None:
    results = [_result(latest_version=_XSS_PAYLOAD)]
    out = _format_html(results)
    assert _XSS_PAYLOAD not in out


def test_format_html_unresolved_cve_shows_placeholder_not_sentinel() -> None:
    """cve_current=-1 is an internal "version unresolved" sentinel — the
    HTML report must render it as "?" like every other output format,
    never as a literal "-1" that looks like a real (negative!) CVE count."""
    results = [_result(cve_current=-1, cve_latest=0)]
    out = _format_html(results)
    assert "-1" not in out
    assert "?" in out


def test_build_rich_html_escapes_malicious_name() -> None:
    results = [_result(name=_XSS_PAYLOAD)]
    out = _build_rich_html(results, path=".")
    assert _XSS_PAYLOAD not in out
    assert "&lt;script&gt;" in out


def test_build_rich_html_escapes_malicious_recommendation() -> None:
    results = [_result(recommendation=_XSS_PAYLOAD)]
    out = _build_rich_html(results, path=".")
    assert _XSS_PAYLOAD not in out


def test_build_rich_html_escapes_malicious_path() -> None:
    out = _build_rich_html([], path=_XSS_PAYLOAD)
    assert _XSS_PAYLOAD not in out
    assert "&lt;script&gt;" in out
