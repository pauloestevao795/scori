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
        "scorecard_score": None,
        "license": None,
        "license_incompatible": None,
        "install_script_risk": None,
        "install_script_signals": [],
        "typosquat_risk": None,
        "typosquat_similar_to": None,
        "active_maintainers": None,
        "days_since_last_commit": None,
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


def test_format_html_includes_scorecard_column() -> None:
    results = [_result(scorecard_score=8.4)]
    out = _format_html(results)
    assert "<th>Scorecard</th>" in out
    assert "<td>8.4</td>" in out


def test_format_html_scorecard_none_shows_placeholder() -> None:
    results = [_result(scorecard_score=None)]
    out = _format_html(results)
    assert "<td>—</td>" in out


def test_build_rich_html_includes_scorecard_column() -> None:
    results = [_result(scorecard_score=8.4)]
    out = _build_rich_html(results, path=".")
    assert "<th>Scorecard</th>" in out
    assert "<td>8.4</td>" in out


def test_format_html_includes_license_column() -> None:
    results = [_result(license="MIT")]
    out = _format_html(results)
    assert "<th>License</th>" in out
    assert "<td>MIT</td>" in out


def test_format_html_license_none_shows_placeholder() -> None:
    results = [_result(license=None)]
    out = _format_html(results)
    assert "<td>—</td>" in out


def test_format_html_flags_incompatible_license() -> None:
    results = [_result(license="GPL-3.0-only", license_incompatible=True)]
    out = _format_html(results)
    assert "⚠ GPL-3.0-only" in out


def test_build_rich_html_includes_license_column() -> None:
    results = [_result(license="Apache-2.0")]
    out = _build_rich_html(results, path=".")
    assert "<th>License</th>" in out
    assert "<td>Apache-2.0</td>" in out


def test_format_html_escapes_malicious_license() -> None:
    results = [_result(license=_XSS_PAYLOAD)]
    out = _format_html(results)
    assert _XSS_PAYLOAD not in out
    assert "&lt;script&gt;" in out
