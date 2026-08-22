"""Word-frequency helper added for M1 authorship matching."""

from __future__ import annotations

from typing import Iterable

# M1 capture probe — unique line so authored_spans can be verified locally.
M1_CAPTURE_PROBE = "authored-span-checkpoint-20260821"


def _normalize_token(raw: str) -> str:
    token = raw.strip().lower()
    if not token:
        raise ValueError("empty token after normalization")
    return token


def _iter_tokens(text: str) -> Iterable[str]:
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    for raw in text.split():
        yield _normalize_token(raw)


def count_words(text: str) -> dict[str, int]:
    """Split on whitespace, lowercase each token, and return a frequency map."""
    frequencies: dict[str, int] = {}
    for token in _iter_tokens(text):
        frequencies[token] = frequencies.get(token, 0) + 1
    return frequencies


def ranked_counts(text: str) -> list[tuple[str, int]]:
    """Return (token, count) pairs sorted by count descending, then token."""
    items = list(count_words(text).items())
    items.sort(key=lambda item: (-item[1], item[0]))
    return items


if __name__ == "__main__":
    sample = "Hello hello world"
    counts = count_words(sample)
    print(counts)
    for word, freq in ranked_counts(sample):
        print(f"{word}: {freq}")
