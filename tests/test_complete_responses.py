# tests/test_complete_responses.py

from app.models.response_completion import (
    complete_chat_with_continuation,
    repair_code_fences,
    strip_stop_markers,
)


def test_strip_stop_markers():
    assert strip_stop_markers("Hello world<|im_end|>ignored") == "Hello world"
    assert strip_stop_markers("Answer\nUser: follow up") == "Answer"


def test_repair_code_fences():
    balanced = "```python\nx = 1\n```"
    assert repair_code_fences(balanced) == balanced

    unclosed = "Here is the code:\n```python\nx = 1"
    repaired = repair_code_fences(unclosed)
    assert repaired.endswith("\n```")
    assert repaired.count("```") == 2


def test_complete_chat_single_pass_stop():
    calls = []

    def fake_complete(messages, max_tokens):
        calls.append((messages, max_tokens))
        return "Full answer in one pass.", "stop"

    text, reason, conts = complete_chat_with_continuation(
        fake_complete,
        [{"role": "user", "content": "Explain AST"}],
        max_tokens=768,
    )
    assert text == "Full answer in one pass."
    assert reason == "stop"
    assert conts == 0
    assert len(calls) == 1


def test_complete_chat_auto_continues_on_length():
    responses = [
        ("Part one ends with ```python\ndef foo():", "length"),
        ("def foo():\n    return 42\n```\nDone.", "stop"),
    ]
    idx = {"i": 0}

    def fake_complete(messages, max_tokens):
        res = responses[idx["i"]]
        idx["i"] += 1
        return res

    text, reason, conts = complete_chat_with_continuation(
        fake_complete,
        [{"role": "user", "content": "Write foo"}],
        max_tokens=768,
        max_continuations=2,
    )
    assert reason == "stop"
    assert conts == 1
    assert text.count("def foo():") == 1
    assert text.endswith("Done.")
    assert text.count("```") == 2


def test_complete_chat_respects_max_continuations_cap():
    calls = 0

    def always_length(messages, max_tokens):
        nonlocal calls
        calls += 1
        return f"chunk-{calls}", "length"

    text, reason, conts = complete_chat_with_continuation(
        always_length,
        [{"role": "user", "content": "Go"}],
        max_continuations=2,
    )
    assert calls == 3
    assert conts == 2
    assert reason == "length"
    assert text == "chunk-1 chunk-2 chunk-3"


def test_complete_chat_stops_on_empty_continuation():
    responses = [("Start of answer", "length"), ("   ", "length")]
    idx = {"i": 0}

    def fake_complete(messages, max_tokens):
        res = responses[idx["i"]]
        idx["i"] += 1
        return res

    text, reason, conts = complete_chat_with_continuation(
        fake_complete,
        [{"role": "user", "content": "Go"}],
        max_continuations=2,
    )
    assert text == "Start of answer"
    assert conts == 1
