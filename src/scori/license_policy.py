"""License classification and compatibility policy.

Answers a different question than the friction score: not "is this version
jump risky" but "does this dependency's license fit the project's own
license." Deliberately never folded into the 0-100 friction score, same
principle as `scorecard_score` — a project pulling in one GPL dependency
isn't more or less risky to *update*, so mixing the two would silently move
every existing score.

`classify()` buckets an SPDX-ish identifier (or free text — not every
registry returns a real SPDX id) into one of four categories. The
compatibility rule is deliberately simple, not a full license-compatibility
matrix: only a copyleft dependency pulled into a permissive project is
flagged. Weak-copyleft (LGPL, MPL, EPL) is common and legally more nuanced
(dynamic linking is generally fine), so it is never flagged — inventing a
false positive there would be worse than staying silent.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING, Literal

import defusedxml.ElementTree as DefusedET

if TYPE_CHECKING:
    from ._types import FrictionResult

LicenseCategory = Literal["permissive", "weak-copyleft", "copyleft", "unknown"]

# Exact-match table, keys normalized upper-case. Covers the common SPDX ids;
# anything else falls through to the free-text keyword heuristic below.
_SPDX_CATEGORY: dict[str, LicenseCategory] = {
    "MIT": "permissive",
    "MIT-0": "permissive",
    "APACHE-2.0": "permissive",
    "BSD-2-CLAUSE": "permissive",
    "BSD-3-CLAUSE": "permissive",
    "BSD-3-CLAUSE-CLEAR": "permissive",
    "ISC": "permissive",
    "0BSD": "permissive",
    "UNLICENSE": "permissive",
    "PYTHON-2.0": "permissive",
    "PYTHON-2.0.1": "permissive",
    "ZLIB": "permissive",
    "WTFPL": "permissive",
    "LGPL-2.1-ONLY": "weak-copyleft",
    "LGPL-2.1-OR-LATER": "weak-copyleft",
    "LGPL-3.0-ONLY": "weak-copyleft",
    "LGPL-3.0-OR-LATER": "weak-copyleft",
    "MPL-1.1": "weak-copyleft",
    "MPL-2.0": "weak-copyleft",
    "EPL-1.0": "weak-copyleft",
    "EPL-2.0": "weak-copyleft",
    "CDDL-1.0": "weak-copyleft",
    "CDDL-1.1": "weak-copyleft",
    "GPL-2.0-ONLY": "copyleft",
    "GPL-2.0-OR-LATER": "copyleft",
    "GPL-3.0-ONLY": "copyleft",
    "GPL-3.0-OR-LATER": "copyleft",
    "AGPL-3.0-ONLY": "copyleft",
    "AGPL-3.0-OR-LATER": "copyleft",
}

# Normalizes common non-canonical spellings registries/free text actually use
# (e.g. "GPLv3", "Apache 2.0", "GPL-3.0") to their canonical SPDX id above.
_ALIAS_RE: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^APACHE[\s-]?2(\.0)?$"), "APACHE-2.0"),
    (re.compile(r"^BSD[\s-]?2[\s-]?CLAUSE$"), "BSD-2-CLAUSE"),
    (re.compile(r"^BSD[\s-]?3[\s-]?CLAUSE$"), "BSD-3-CLAUSE"),
    (re.compile(r"^GPL[\s-]?V?2(\.0)?(\+)?$"), "GPL-2.0-OR-LATER"),
    (re.compile(r"^GPL[\s-]?V?3(\.0)?(\+)?$"), "GPL-3.0-OR-LATER"),
    (re.compile(r"^LGPL[\s-]?V?2\.1(\+)?$"), "LGPL-2.1-OR-LATER"),
    (re.compile(r"^LGPL[\s-]?V?3(\.0)?(\+)?$"), "LGPL-3.0-OR-LATER"),
    (re.compile(r"^AGPL[\s-]?V?3(\.0)?(\+)?$"), "AGPL-3.0-OR-LATER"),
    (re.compile(r"^MPL[\s-]?V?2(\.0)?$"), "MPL-2.0"),
]


def _keyword_fallback(text: str) -> LicenseCategory:
    """Best-effort classification for free text that matched no known SPDX
    id (e.g. "GNU General Public License v3.0", straight from a registry
    that doesn't normalize to SPDX). Order matters: AGPL/GPL must be checked
    before the generic "GPL" substring would also match LGPL."""
    upper = text.upper()
    if "AGPL" in upper:
        return "copyleft"
    if "LGPL" in upper or "LESSER GENERAL PUBLIC" in upper:
        return "weak-copyleft"
    if "GPL" in upper or "GENERAL PUBLIC LICENSE" in upper:
        return "copyleft"
    if "MOZILLA" in upper or "MPL" in upper or "ECLIPSE" in upper or "EPL" in upper:
        return "weak-copyleft"
    if any(
        kw in upper
        for kw in ("MIT", "APACHE", "BSD", "ISC LICENSE", "UNLICENSE", "ZLIB", "WTFPL")
    ):
        return "permissive"
    return "unknown"


def to_spdx_id(raw_license: str) -> str | None:
    """Return the canonical SPDX id for `raw_license` when it's recognized
    (exact match or a common alias like "GPLv3"), else None for free text
    scori has no confident SPDX mapping for (e.g. a NuGet `licenseUrl`, or
    wording an upstream registry never normalized)."""
    normalized = raw_license.strip().upper()
    if normalized in _SPDX_CATEGORY:
        return normalized
    for pattern, canonical in _ALIAS_RE:
        if pattern.match(normalized):
            return canonical
    return None


def classify(raw_license: str | None) -> LicenseCategory:
    """Classify a license identifier/expression into a broad category.

    Returns "unknown" for None/empty input or text that matches nothing —
    not an error, just not enough signal to apply a compatibility rule to.
    """
    if not raw_license:
        return "unknown"
    cleaned = raw_license.strip()
    if not cleaned:
        return "unknown"
    normalized = cleaned.upper()
    if normalized in _SPDX_CATEGORY:
        return _SPDX_CATEGORY[normalized]
    for pattern, canonical in _ALIAS_RE:
        if pattern.match(normalized):
            return _SPDX_CATEGORY[canonical]
    return _keyword_fallback(cleaned)


def is_incompatible(
    dependency_license: str | None,
    project_category: LicenseCategory,
    deny_list: frozenset[str] = frozenset(),
) -> bool | None:
    """Whether `dependency_license` looks incompatible with a project whose
    own license classifies as `project_category`.

    None means no license could be resolved for the dependency at all —
    reserved strictly for that case, never for "resolved but compatible"
    (which is False). A denylisted identifier is always flagged regardless
    of category, even if the project's own license is unknown.
    """
    if not dependency_license:
        return None
    if dependency_license.strip().upper() in deny_list:
        return True
    return (
        project_category == "permissive"
        and classify(dependency_license) == "copyleft"
    )


# ---------------------------------------------------------------------------
# scanning project's own license — .scori.toml override, else manifest sniff
# ---------------------------------------------------------------------------


def _license_from_pyproject(path: Path) -> str | None:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    project = data.get("project") or {}
    license_field = project.get("license")
    if isinstance(license_field, str) and license_field.strip():
        return license_field.strip()
    if isinstance(license_field, dict):
        text = license_field.get("text")
        if isinstance(text, str) and text.strip():
            return text.strip()
    for classifier in project.get("classifiers") or []:
        if isinstance(classifier, str) and classifier.startswith("License ::"):
            return classifier.rsplit("::", 1)[-1].strip()
    return None


def _license_from_package_json(path: Path) -> str | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    license_field = data.get("license")
    if isinstance(license_field, str) and license_field.strip():
        return license_field.strip()
    return None


def _license_from_cargo_toml(path: Path) -> str | None:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    package = data.get("package") or {}
    license_field = package.get("license")
    if isinstance(license_field, str) and license_field.strip():
        return license_field.strip()
    return None


def _license_from_composer_json(path: Path) -> str | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    license_field = data.get("license")
    if isinstance(license_field, str) and license_field.strip():
        return license_field.strip()
    if (
        isinstance(license_field, list)
        and license_field
        and isinstance(license_field[0], str)
    ):
        return license_field[0].strip()
    return None


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _license_from_pom_xml(path: Path) -> str | None:
    try:
        root = DefusedET.fromstring(path.read_text(encoding="utf-8"))
    except (OSError, ET.ParseError):
        return None
    for el in root.iter():
        if _strip_ns(el.tag) != "license":
            continue
        for child in el:
            if _strip_ns(child.tag) == "name" and child.text and child.text.strip():
                return child.text.strip()
    return None


def detect_project_license(project_root: Path) -> str | None:
    """Best-effort detection of the scanning project's own license, read
    directly from whichever root manifest exists (pyproject.toml,
    package.json, Cargo.toml, composer.json, pom.xml, in that order).

    Doesn't walk into a monorepo's subprojects, and doesn't attempt Gemfile
    (RubyGems' Gemfile carries no reliable project-license field) — a
    `.scori.toml [license] project = "..."` override always takes priority
    over this detection and should be used when it guesses wrong.
    """
    for filename, detector in (
        ("pyproject.toml", _license_from_pyproject),
        ("package.json", _license_from_package_json),
        ("Cargo.toml", _license_from_cargo_toml),
        ("composer.json", _license_from_composer_json),
        ("pom.xml", _license_from_pom_xml),
    ):
        path = project_root / filename
        if path.exists():
            found = detector(path)
            if found:
                return found
    return None


def apply_license_compliance(
    results: list[FrictionResult], project_root: Path
) -> None:
    """Fill in `license_incompatible` on every result that already carries a
    `license` value (set per-dependency by each ecosystem's own compute_*()).

    Mutates `results` in place. Project-wide license policy — which license
    the *scanning project itself* uses, and any `.scori.toml` denylist — is
    identical for every dependency in one run, so it's resolved once here
    as a thin post-pass rather than threading it through every ecosystem
    adapter's own compute_*() signature.
    """
    from .config import ScoriConfig

    cfg = ScoriConfig.load(project_root)
    project_license = cfg.license_project or detect_project_license(project_root)
    project_category = classify(project_license)
    for r in results:
        r["license_incompatible"] = is_incompatible(
            r["license"], project_category, cfg.license_deny
        )
