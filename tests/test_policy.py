from scori._types import FrictionResult
from scori.policy import CheckRule, evaluate_rules, known_condition_keys


def _result(
    name: str = "pkg",
    score: int = 20,
    label: str = "Low",
    cve_current: int = 0,
    license_incompatible: bool | None = None,
    active_maintainers: int | None = None,
    scorecard_score: float | None = None,
) -> FrictionResult:
    return FrictionResult(
        name=name,
        current_version="1.0.0",
        latest_version="1.1.0",
        score=score,
        label=label,  # type: ignore[arg-type]
        version_jump="minor",
        breaking_signals=[],
        transitive_affected=0,
        months_outdated=1.0,
        yanked=False,
        recommendation="Safe to update",
        cve_current=cve_current,
        cve_latest=0,
        cwe_ids=[],
        scorecard_score=scorecard_score,
        license=None,
        license_incompatible=license_incompatible,
        install_script_risk=None,
        install_script_signals=[],
        typosquat_risk=None,
        typosquat_similar_to=None,
        active_maintainers=active_maintainers,
        days_since_last_commit=None,
    )


def test_fail_rule_fires() -> None:
    rule = CheckRule(
        name="critical-with-cve",
        conditions={"label": "Critical", "cve_current_gt": 0},
        action="fail",
    )
    matches = evaluate_rules(
        [_result(name="red-dep", label="Critical", cve_current=2)], [rule]
    )
    assert len(matches) == 1
    assert matches[0].action == "fail"
    assert matches[0].dependency == "red-dep"


def test_fail_rule_does_not_fire_when_not_all_conditions_match() -> None:
    rule = CheckRule(
        name="critical-with-cve",
        conditions={"label": "Critical", "cve_current_gt": 0},
        action="fail",
    )
    # Critical label but no CVE — only one of two AND'd conditions matches.
    matches = evaluate_rules([_result(label="Critical", cve_current=0)], [rule])
    assert matches == []


def test_warn_rule_fires_independently_of_fail() -> None:
    rule = CheckRule(
        name="license-flagged", conditions={"license_incompatible": True}, action="warn"
    )
    matches = evaluate_rules([_result(license_incompatible=True)], [rule])
    assert len(matches) == 1
    assert matches[0].action == "warn"


def test_bool_condition_requires_exact_match() -> None:
    rule = CheckRule(
        name="license-flagged", conditions={"license_incompatible": True}, action="warn"
    )
    # license_incompatible is False, not True — must not match.
    assert evaluate_rules([_result(license_incompatible=False)], [rule]) == []
    # license_incompatible is None (not checked) — must not match either.
    assert evaluate_rules([_result(license_incompatible=None)], [rule]) == []


def test_numeric_suffixes() -> None:
    gt = CheckRule(name="gt", conditions={"score_gt": 50}, action="warn")
    gte = CheckRule(name="gte", conditions={"score_gte": 50}, action="warn")
    lt = CheckRule(name="lt", conditions={"score_lt": 50}, action="warn")
    lte = CheckRule(name="lte", conditions={"score_lte": 50}, action="warn")
    eq = CheckRule(name="eq", conditions={"score_eq": 50}, action="warn")

    at_50 = _result(score=50)
    assert evaluate_rules([at_50], [gt]) == []
    assert len(evaluate_rules([at_50], [gte])) == 1
    assert evaluate_rules([at_50], [lt]) == []
    assert len(evaluate_rules([at_50], [lte])) == 1
    assert len(evaluate_rules([at_50], [eq])) == 1

    above_50 = _result(score=80)
    assert len(evaluate_rules([above_50], [gt])) == 1
    assert evaluate_rules([above_50], [lt]) == []


def test_numeric_condition_never_matches_unavailable_signal() -> None:
    # active_maintainers is None for most ecosystems — a numeric
    # condition must never silently treat that as 0.
    rule = CheckRule(
        name="low-bus-factor", conditions={"active_maintainers_lte": 1}, action="warn"
    )
    assert evaluate_rules([_result(active_maintainers=None)], [rule]) == []
    assert len(evaluate_rules([_result(active_maintainers=1)], [rule])) == 1


def test_unknown_condition_key_never_matches() -> None:
    rule = CheckRule(name="typo", conditions={"scor_gte": 10}, action="fail")
    assert evaluate_rules([_result(score=100)], [rule]) == []


def test_rule_with_no_conditions_never_matches() -> None:
    rule = CheckRule(name="empty", conditions={}, action="fail")
    assert evaluate_rules([_result()], [rule]) == []


def test_known_condition_keys_covers_label_bool_and_numeric() -> None:
    keys = known_condition_keys()
    assert "label" in keys
    assert "license_incompatible" in keys
    assert "cve_current_gt" in keys
    assert "score_gte" in keys
    assert "unrelated_field" not in keys
