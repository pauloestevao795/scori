from pathlib import Path

from scori.config import ScoriConfig


def test_default_config_no_file(tmp_path: Path) -> None:
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.threshold == 75
    assert cfg.profile == "balanced"
    assert cfg.ignore == []
    assert cfg.license_project is None
    assert cfg.license_deny == frozenset()
    assert cfg.docker_image is None


def test_docker_image_override(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        '[resolution]\ndocker_image = "myapp:latest"\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.docker_image == "myapp:latest"


def test_docker_image_blank_is_none(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[resolution]\ndocker_image = "   "\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.docker_image is None


def test_docker_image_section_absent_defaults_to_none(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[scori]\nprofile = "conservative"\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.docker_image is None


def test_conservative_profile(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[scori]\nprofile = "conservative"\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.threshold == 50
    assert cfg.profile == "conservative"


def test_aggressive_profile(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[scori]\nprofile = "aggressive"\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.threshold == 90


def test_explicit_threshold_overrides_profile(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        '[scori]\nprofile = "conservative"\nthreshold = 60\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.threshold == 60
    assert cfg.profile == "conservative"


def test_ignore_list_normalized(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        '[ignore]\npackages = ["Boto3", "some_lib"]\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert "boto3" in cfg.ignore
    assert "some-lib" in cfg.ignore


def test_malformed_toml_returns_defaults(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text("not valid toml !!!")
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.threshold == 75


def test_unknown_profile_falls_back_to_balanced(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[scori]\nprofile = "ultra"\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.profile == "balanced"
    assert cfg.threshold == 75


def test_license_project_override(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[license]\nproject = "MIT"\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.license_project == "MIT"


def test_license_deny_list_normalized(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        '[license]\ndeny = ["gpl-3.0-only", " AGPL-3.0-only "]\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.license_deny == frozenset({"GPL-3.0-ONLY", "AGPL-3.0-ONLY"})


def test_license_section_absent_defaults(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text('[scori]\nprofile = "conservative"\n')
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.license_project is None
    assert cfg.license_deny == frozenset()


def test_check_rules_absent_defaults_to_empty_list(tmp_path: Path) -> None:
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.rules == []


def test_check_rule_parsed(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "critical-with-cve"\n'
        "if = { label = \"Critical\", cve_current_gt = 0 }\n"
        'action = "fail"\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert len(cfg.rules) == 1
    rule = cfg.rules[0]
    assert rule.name == "critical-with-cve"
    assert rule.action == "fail"
    assert rule.conditions == {"label": "Critical", "cve_current_gt": 0}


def test_check_rule_action_defaults_to_warn(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "license-flagged"\n'
        "if = { license_incompatible = true }\n"
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.rules[0].action == "warn"


def test_check_rule_missing_name_gets_positional_default(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\nif = { label = \"Critical\" }\n"
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.rules[0].name == "rule-0"


def test_check_rule_missing_if_is_skipped(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        '[[check.rule]]\nname = "broken"\naction = "fail"\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.rules == []


def test_check_rule_unknown_condition_key_is_skipped(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "typo"\n'
        "if = { scor_gte = 10 }\n"
        'action = "fail"\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.rules == []


def test_check_rule_invalid_action_falls_back_to_warn(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "weird-action"\n'
        "if = { label = \"Critical\" }\n"
        'action = "explode"\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert cfg.rules[0].action == "warn"


def test_multiple_check_rules_parsed_in_order(tmp_path: Path) -> None:
    (tmp_path / ".scori.toml").write_text(
        "[[check.rule]]\n"
        'name = "a"\n'
        "if = { label = \"Critical\" }\n"
        'action = "fail"\n'
        "\n"
        "[[check.rule]]\n"
        'name = "b"\n'
        "if = { license_incompatible = true }\n"
        'action = "warn"\n'
    )
    cfg = ScoriConfig.load(tmp_path)
    assert [r.name for r in cfg.rules] == ["a", "b"]
