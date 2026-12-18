"""Per-project .scori.toml configuration loading."""

from __future__ import annotations

import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .policy import CheckRule, known_condition_keys

_PROFILE_THRESHOLDS: dict[str, int] = {
    "conservative": 50,
    "balanced": 75,
    "aggressive": 90,
}

_DEFAULT_PROFILE = "balanced"
_DEFAULT_THRESHOLD = 75


def _normalize_package(name: str) -> str:
    """Normalize package name: lowercase, hyphens instead of underscores/dots."""
    return name.lower().replace("_", "-").replace(".", "-")


def _parse_check_rules(raw: dict[str, Any]) -> list[CheckRule]:
    """Parse `[[check.rule]]` entries into CheckRule objects, skipping any
    malformed entry with a warning on stderr rather than raising — same
    tone as every other defensive parse in this file. A key typo'd past
    `known_condition_keys()` is also skipped here (not evaluated as a
    silent no-op rule), so a `.scori.toml` mistake is visible immediately
    rather than only showing up as "this rule never fires"."""
    check_section = raw.get("check", {})
    if not isinstance(check_section, dict):
        return []
    rule_entries = check_section.get("rule", [])
    if not isinstance(rule_entries, list):
        return []

    valid_keys = known_condition_keys()
    rules: list[CheckRule] = []
    for i, entry in enumerate(rule_entries):
        if not isinstance(entry, dict):
            print(
                f"warning: .scori.toml [[check.rule]] entry {i} is not a table, "
                "skipping",
                file=sys.stderr,
            )
            continue

        conditions = entry.get("if")
        if not isinstance(conditions, dict) or not conditions:
            print(
                f"warning: .scori.toml [[check.rule]] entry {i} has no 'if' "
                "conditions, skipping",
                file=sys.stderr,
            )
            continue

        unknown = sorted(k for k in conditions if k not in valid_keys)
        if unknown:
            print(
                f"warning: .scori.toml [[check.rule]] entry {i} has unrecognized "
                f"condition key(s) {unknown}, skipping",
                file=sys.stderr,
            )
            continue

        name_raw = entry.get("name")
        name = (
            str(name_raw).strip()
            if isinstance(name_raw, str) and name_raw.strip()
            else f"rule-{i}"
        )
        action_raw = entry.get("action", "warn")
        action: Literal["fail", "warn"] = "fail" if action_raw == "fail" else "warn"
        rules.append(CheckRule(name=name, conditions=dict(conditions), action=action))
    return rules


@dataclass
class ScoriConfig:
    threshold: int = _DEFAULT_THRESHOLD
    profile: str = _DEFAULT_PROFILE
    ignore: list[str] = field(default_factory=list)
    license_project: str | None = None
    license_deny: frozenset[str] = frozenset()
    rules: list[CheckRule] = field(default_factory=list)
    docker_image: str | None = None

    @classmethod
    def load(cls, project_root: Path) -> ScoriConfig:
        """Load config from .scori.toml in project_root.

        Returns defaults if the file does not exist or is malformed.
        """
        config_path = project_root / ".scori.toml"
        if not config_path.exists():
            return cls()

        try:
            raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError):
            return cls()

        scori_section = raw.get("scori", {})
        if not isinstance(scori_section, dict):
            return cls()

        profile = scori_section.get("profile", _DEFAULT_PROFILE)
        if profile not in _PROFILE_THRESHOLDS:
            profile = _DEFAULT_PROFILE

        # Profile sets the default threshold; explicit threshold overrides it
        default_threshold = _PROFILE_THRESHOLDS[profile]
        threshold_raw = scori_section.get("threshold", default_threshold)
        try:
            threshold = int(threshold_raw)
        except (TypeError, ValueError):
            threshold = default_threshold

        ignore_section = raw.get("ignore", {})
        if not isinstance(ignore_section, dict):
            ignore_section = {}

        packages_raw = ignore_section.get("packages", [])
        if not isinstance(packages_raw, list):
            packages_raw = []

        ignore = [
            _normalize_package(str(p)) for p in packages_raw if isinstance(p, str) and p
        ]

        license_section = raw.get("license", {})
        if not isinstance(license_section, dict):
            license_section = {}

        license_project_raw = license_section.get("project")
        license_project = (
            str(license_project_raw).strip()
            if isinstance(license_project_raw, str) and license_project_raw.strip()
            else None
        )

        deny_raw = license_section.get("deny", [])
        if not isinstance(deny_raw, list):
            deny_raw = []
        license_deny = frozenset(
            str(d).strip().upper() for d in deny_raw if isinstance(d, str) and d.strip()
        )

        rules = _parse_check_rules(raw)

        resolution_section = raw.get("resolution", {})
        if not isinstance(resolution_section, dict):
            resolution_section = {}
        docker_image_raw = resolution_section.get("docker_image")
        docker_image = (
            str(docker_image_raw).strip()
            if isinstance(docker_image_raw, str) and docker_image_raw.strip()
            else None
        )

        return cls(
            threshold=threshold,
            profile=profile,
            ignore=ignore,
            license_project=license_project,
            license_deny=license_deny,
            rules=rules,
            docker_image=docker_image,
        )
