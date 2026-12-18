from unittest.mock import patch

from scori.summarise import _make_digest_prompt, summarise_digest


def test_make_digest_prompt_includes_every_line_and_omitted_count() -> None:
    lines = ["a: 1.0.0 → 2.0.0 | score=90 Critical", "b: 1.0.0 → 1.1.0 | score=10 Low"]
    prompt = _make_digest_prompt(lines, omitted_count=5)
    assert "a: 1.0.0 → 2.0.0" in prompt
    assert "b: 1.0.0 → 1.1.0" in prompt
    assert "5 more lower-risk pending update(s)" in prompt


def test_make_digest_prompt_no_omitted_footnote_when_zero() -> None:
    prompt = _make_digest_prompt(["a: 1.0.0 → 2.0.0 | score=90 Critical"], 0)
    assert "more lower-risk" not in prompt


def test_summarise_digest_empty_lines_returns_empty_without_any_call() -> None:
    with patch("scori.summarise._try_ollama") as mock_ollama:
        assert summarise_digest([]) == ""
    mock_ollama.assert_not_called()


def test_summarise_digest_returns_ollama_result_without_trying_others() -> None:
    lines = ["a: 1.0.0 → 2.0.0 | score=90 Critical"]
    with (
        patch("scori.summarise._try_ollama", return_value="brief text"),
        patch("scori.summarise._try_claude") as mock_claude,
        patch("scori.summarise._try_openai") as mock_openai,
    ):
        assert summarise_digest(lines, omitted_count=2) == "brief text"
    mock_claude.assert_not_called()
    mock_openai.assert_not_called()


def test_summarise_digest_falls_back_to_claude_with_higher_max_tokens() -> None:
    lines = ["a: 1.0.0 → 2.0.0 | score=90 Critical"]
    with (
        patch("scori.summarise._try_ollama", return_value=None),
        patch("scori.summarise._try_claude", return_value="brief text") as mock_claude,
        patch("scori.summarise._try_openai") as mock_openai,
    ):
        assert summarise_digest(lines) == "brief text"
    mock_claude.assert_called_once()
    assert mock_claude.call_args.kwargs.get("max_tokens") == 500
    mock_openai.assert_not_called()


def test_summarise_digest_falls_back_to_openai_with_higher_max_tokens() -> None:
    lines = ["a: 1.0.0 → 2.0.0 | score=90 Critical"]
    with (
        patch("scori.summarise._try_ollama", return_value=None),
        patch("scori.summarise._try_claude", return_value=None),
        patch("scori.summarise._try_openai", return_value="brief text") as mock_openai,
    ):
        assert summarise_digest(lines) == "brief text"
    mock_openai.assert_called_once()
    assert mock_openai.call_args.kwargs.get("max_tokens") == 500


def test_summarise_digest_all_providers_fail_returns_empty() -> None:
    lines = ["a: 1.0.0 → 2.0.0 | score=90 Critical"]
    with (
        patch("scori.summarise._try_ollama", return_value=None),
        patch("scori.summarise._try_claude", return_value=None),
        patch("scori.summarise._try_openai", return_value=None),
    ):
        assert summarise_digest(lines) == ""
