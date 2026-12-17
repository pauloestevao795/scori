from scori.typosquat import _levenshtein, _normalize, check_typosquat


def test_levenshtein_identical_strings() -> None:
    assert _levenshtein("requests", "requests") == 0


def test_levenshtein_one_substitution() -> None:
    assert _levenshtein("requests", "reqeests") == 1


def test_levenshtein_empty_strings() -> None:
    assert _levenshtein("", "abc") == 3
    assert _levenshtein("abc", "") == 3
    assert _levenshtein("", "") == 0


def test_normalize_folds_underscore_to_hyphen_and_lowercases() -> None:
    assert _normalize("Python_Dateutil") == "python-dateutil"


def test_typosquat_flags_known_real_world_pair_reqeusts_vs_requests() -> None:
    risk, similar_to = check_typosquat("reqeusts", "python")
    assert risk is True
    assert similar_to == "requests"


def test_typosquat_flags_known_real_world_pair_colourama_vs_colorama() -> None:
    risk, similar_to = check_typosquat("colourama", "python")
    assert risk is True
    assert similar_to == "colorama"


def test_typosquat_flags_known_real_world_npm_pair_crossenv_vs_cross_env() -> None:
    risk, similar_to = check_typosquat("crossenv", "npm")
    assert risk is True
    assert similar_to == "cross-env"


def test_typosquat_does_not_flag_the_popular_package_itself() -> None:
    assert check_typosquat("requests", "python") == (False, None)
    assert check_typosquat("lodash", "npm") == (False, None)


def test_typosquat_does_not_flag_underscore_hyphen_variant_of_itself() -> None:
    # python-dateutil is popular; the underscore spelling is the same name
    # under PyPI's own normalization rules, not a look-alike of it.
    assert check_typosquat("python_dateutil", "python") == (False, None)


def test_typosquat_does_not_flag_unrelated_name() -> None:
    risk, similar_to = check_typosquat("my-totally-unrelated-package-xyz", "npm")
    assert risk is False
    assert similar_to is None


def test_typosquat_unsupported_ecosystem_is_none() -> None:
    assert check_typosquat("whatever", "go") == (None, None)
    assert check_typosquat("whatever", "rust") == (None, None)
    assert check_typosquat("whatever", "docker") == (None, None)
