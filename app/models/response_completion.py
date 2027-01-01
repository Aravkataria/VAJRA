# app/models/response_completion.py

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Sequence, Tuple

DEFAULT_STOP_MARKERS: Tuple[str, ...] = (
    "<|im_end|>",
    "<|im_start|>",
    "<|endoftext|>",
    "\nUser:",
    "\n\nUser:",
)

CONTINUATION_PROMPT = (
    "Continue your previous response from the exact character where you stopped. "
    "Do not repeat anything you already wrote."
)


def strip_stop_markers(text: str, stop_markers: Sequence[str] = DEFAULT_STOP_MARKERS) -> str:
    cleaned = text or ""
    for marker in stop_markers:
        if marker in cleaned:
            cleaned = cleaned.split(marker, 1)[0]
    return cleaned.strip()


def repair_code_fences(text: str) -> str:
    cleaned = (text or "").strip()
    if cleaned and cleaned.count("```") % 2 != 0:
        cleaned += "\n```"
    return cleaned


def _dedupe_overlap(existing: str, addition: str, max_overlap: int = 80) -> str:
    if not existing or not addition:
        return addition
    limit = min(len(existing), len(addition), max_overlap)
    for size in range(limit, 4, -1):
        if existing.endswith(addition[:size]):
            return addition[size:]
    return addition


def complete_chat_with_continuation(
    complete_fn: Callable[[List[Dict[str, str]], int], Tuple[str, Optional[str]]],
    messages: List[Dict[str, str]],
    max_tokens: int = 768,
    max_continuations: int = 2,
    stop_markers: Sequence[str] = DEFAULT_STOP_MARKERS,
) -> Tuple[str, Optional[str], int]:
    """
    Execute a chat completion and automatically continue if the model stops
    with finish_reason == 'length' (token budget reached before EOS).

    Returns:
        (final_text, final_finish_reason, continuation_count)
    """
    working_messages: List[Dict[str, str]] = [dict(m) for m in messages]
    accumulated = ""
    finish_reason: Optional[str] = None
    continuations = 0

    for attempt in range(max_continuations + 1):
        raw_chunk, finish_reason = complete_fn(working_messages, max_tokens)
        chunk = strip_stop_markers(raw_chunk, stop_markers)

        if attempt == 0:
            accumulated = chunk
        else:
            if not chunk:
                break
            trimmed = _dedupe_overlap(accumulated, chunk)
            if not trimmed.strip():
                break
            if accumulated and not accumulated.endswith((" ", "\n")) and not trimmed.startswith((" ", "\n", ".", ",", ";", ":", ")", "]", "}")):
                accumulated += " "
            accumulated += trimmed

        if finish_reason != "length":
            break
        if attempt >= max_continuations:
            break

        continuations += 1
        working_messages = list(messages) + [
            {"role": "assistant", "content": accumulated},
            {"role": "user", "content": CONTINUATION_PROMPT},
        ]

    return repair_code_fences(accumulated), finish_reason, continuations
