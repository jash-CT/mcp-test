"""Word-frequency helper added for M1 authorship matching."""

from __future__ import annotations

import re
from typing import Iterable


_TOKEN_RE = re.compile(r"[a-z0-9]+(?:'[a-z0-9]+)?", re.IGNORECASE)


def normalize_tokens(text: str) -> list[str]:
    """Split text into lowercase alphanumeric tokens, dropping punctuation."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    return [match.group(0).lower() for match in _TOKEN_RE.finditer(text)]


def count_words(text: str) -> dict[str, int]:
    """Return a lowercase frequency map of normalized tokens."""
    counts: dict[str, int] = {}
    for token in normalize_tokens(text):
        counts[token] = counts.get(token, 0) + 1
    return counts


def top_n_words(text: str, n: int = 5) -> list[tuple[str, int]]:
    """Return the n most common tokens, ties broken alphabetically."""
    if n < 1:
        raise ValueError("n must be at least 1")
    ranked = _sorted_counts(count_words(text))
    return ranked[:n]


def merge_counts(parts: Iterable[str]) -> dict[str, int]:
    """Combine word counts from several strings into one map."""
    combined: dict[str, int] = {}
    for part in parts:
        for token, freq in count_words(part).items():
            combined[token] = combined.get(token, 0) + freq
    return combined


def _sorted_counts(counts: dict[str, int]) -> list[tuple[str, int]]:
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


if __name__ == "__main__":
    sample = "Hello, hello world! Hello attribution demo."
    frequencies = count_words(sample)
    print(frequencies)
    for word, freq in top_n_words(sample, n=3):
        print(f"{word}: {freq}")
