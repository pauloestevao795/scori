"""Shared types across scori modules."""

from typing import Literal, TypedDict

FrictionLabel = Literal["Low", "Medium", "High", "Critical", "Unknown"]
VersionJump = Literal["patch", "minor", "major", "unknown"]


class Dependency(TypedDict):
    name: str
    version_spec: str  # e.g. ">=2.0,<3.0"; empty means unpinned
    source_file: str  # e.g. "pyproject.toml"


class FrictionResult(TypedDict):
    name: str
    current_version: str
    latest_version: str
    score: int  # 0–100
    label: FrictionLabel
    version_jump: VersionJump
    breaking_signals: list[str]
    transitive_affected: int
    months_outdated: float
    yanked: bool
    recommendation: str
    cve_current: int  # vuln count in current version (-1 = version unresolved)
    cve_latest: int  # vuln count in latest version
    cwe_ids: list[str]  # CWE weakness IDs found in current version (e.g. ["CWE-79"])
    scorecard_score: float | None  # OpenSSF Scorecard 0-10 (None = not available)
    license: str | None  # raw license identifier/expression from the registry
    license_incompatible: bool | None  # True = flagged vs. project's own license
    install_script_risk: bool | None  # True = can run code at install time; None = n/a
    install_script_signals: list[str]  # human-readable findings behind the flag above
    typosquat_risk: bool | None  # True = name looks like a popular package; None = n/a
    typosquat_similar_to: str | None  # the popular package it looks like, when flagged
    active_maintainers: int | None  # contributors with a commit in the last 90 days
    days_since_last_commit: int | None  # age of the default branch's newest commit
