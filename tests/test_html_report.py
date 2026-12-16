"""Tests for HTML report generation — guards against stored XSS via untrusted
package names/versions (fixed in v1.2.5: both builders now html.escape() every
field sourced from manifest parsing or registry responses)."""

from __future__ import annotations

from scori._types import FrictionResult
from scori.__main__ import _build_rich_html, _format_html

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
        "alternatives": [],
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


def test_build_rich_html_escapes_malicious_alternative() -> None:
    results = [_result(cve_current=1, alternatives=[_XSS_PAYLOAD])]
    out = _build_rich_html(results, path=".")
    assert _XSS_PAYLOAD not in out
