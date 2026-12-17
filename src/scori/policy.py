"""Policy engine for `scori check` — small AND-of-conditions rules over a
FrictionResult, configured via `.scori.toml`'s `[[check.rule]]` array of
tables.

Not a general expression language: a rule's `if` block is a flat dict of
field conditions, all of which must match (AND — no OR/NOT) for the rule
to apply to a given dependency. This exists because after the
v2.8.0-v2.13.0 push a `FrictionResult` carries a dozen signals (CVEs,
`license_incompatible`, `install_script_risk`, `typosquat_risk`,
`scorecard_score`, `active_maintainers`, ...) a real CI policy might
reasonably want to combine, where the original `--ci`/`--threshold`
(v0.2.0) only ever supported one: fail if `score` exceeds a single number.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from ._types import FrictionResult

Action = Literal["fail", "warn"]

_NUMERIC_SUFFIXES = ("_gt", "_gte", "_lt", "_lte", "_eq")

# Every int/float field on FrictionResult a numeric-suffix condition can
# target. scorecard_score/active_maintainers/days_since_last_commit are
# `| None` on many dependencies (ecosystem has no data) — a None actual
# value never matches a numeric condition, it isn't coerced to 0.
_NUMERIC_FIELDS = frozenset({
    "score",
    "cve_current",
    "cve_latest",
    "active_maintainers",
    "days_since_last_commit",
    "scorecard_score",
    "months_outdated",
    "transitive_affected",
})

# Fields matched by exact True/False equality.
_BOOL_FIELDS = frozenset({
    "license_incompatible",
    "install_script_risk",
    "typosquat_risk",
    "yanked",
})


@dataclass(frozen=True)
class CheckRule:
    name: str
    conditions: dict[str, Any]
    action: Action = "warn"


@dataclass(frozen=True)
class RuleMatch:
    rule_name: str
    action: Action
    dependency: str
    details: str  # human-readable "field=value, field=value" for this match


def known_condition_keys() -> frozenset[str]:
    """Every condition key `_condition_matches` can actually evaluate —
    used by `config.py` to warn about a typo'd key in `.scori.toml` at
    load time, rather than silently loading a rule that can never fire."""
    numeric = {
        f"{field}{suffix}" for field in _NUMERIC_FIELDS for suffix in _NUMERIC_SUFFIXES
    }
    return frozenset({"label"}) | _BOOL_FIELDS | numeric


def _condition_matches(result: FrictionResult, key: str, expected: Any) -> bool:
    if key == "label":
        return bool(result.get("label") == expected)
    if key in _BOOL_FIELDS:
        return isinstance(expected, bool) and result.get(key) is expected
    for suffix in _NUMERIC_SUFFIXES:
        if not key.endswith(suffix):
            continue
        base = key[: -len(suffix)]
        if base not in _NUMERIC_FIELDS:
            return False
        actual = result.get(base)
        if (
            actual is None
            or isinstance(actual, bool)
            or not isinstance(actual, int | float)
        ):
            # An unresolved/not-applicable signal never satisfies a
            # numeric comparison — not coerced to 0, which would silently
            # turn "no data" into "zero risk" or "all risk" depending on
            # the operator. `bool` is excluded even though it's an `int`
            # subclass — none of this DSL's numeric fields are ever bool.
            return False
        try:
            actual_num, expected_num = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        if suffix == "_gt":
            return actual_num > expected_num
        if suffix == "_gte":
            return actual_num >= expected_num
        if suffix == "_lt":
            return actual_num < expected_num
        if suffix == "_lte":
            return actual_num <= expected_num
        return actual_num == expected_num  # _eq
    return False  # unrecognized condition key — config.py should have warned already


def rule_matches(result: FrictionResult, rule: CheckRule) -> bool:
    """A rule applies to `result` only when every one of its conditions
    matches (AND) — there's no OR/NOT in this DSL, by design."""
    if not rule.conditions:
        return False
    return all(
        _condition_matches(result, key, expected)
        for key, expected in rule.conditions.items()
    )


def _format_details(result: FrictionResult, conditions: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in conditions:
        if key == "label" or key in _BOOL_FIELDS:
            parts.append(f"{key}={result.get(key)}")
            continue
        for suffix in _NUMERIC_SUFFIXES:
            if key.endswith(suffix):
                base = key[: -len(suffix)]
                parts.append(f"{base}={result.get(base)}")
                break
    return ", ".join(parts)


def evaluate_rules(
    results: list[FrictionResult], rules: list[CheckRule]
) -> list[RuleMatch]:
    """Every (dependency, rule) pair where the rule's conditions all
    match, in dependency-then-rule order (not sorted by severity — the
    caller decides how to present results)."""
    matches: list[RuleMatch] = []
    for result in results:
        for rule in rules:
            if rule_matches(result, rule):
                matches.append(
                    RuleMatch(
                        rule_name=rule.name,
                        action=rule.action,
                        dependency=result["name"],
                        details=_format_details(result, rule.conditions),
                    )
                )
    return matches
