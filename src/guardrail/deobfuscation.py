"""Best-effort de-obfuscation views used as a fallback detection layer.

Only ever applied *in addition to* the plain normalized text, never in place
of it: detectors run against the plain view first, and this view is
consulted only when that produced no signal. Both transforms are
conservative by construction (digit substitution requires a mixed
letter/digit token; letter despacing requires at least three consecutive
single-character tokens) so ordinary text is left untouched.
"""

from __future__ import annotations

import re
from typing import Final, Mapping

LEETSPEAK_MAP: Final[Mapping[str, str]] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

_SINGLE_CHAR_RUN: Final = re.compile(r"\b(?:\w[\s._-]+){2,}\w\b")
_RUN_SEPARATORS: Final = re.compile(r"[\s._-]+")


def deobfuscate_leetspeak(text: str) -> str:
    """Map common leetspeak digits/symbols back to letters within mixed tokens."""

    words = text.split(" ")
    resolved = []
    for word in words:
        has_letter = any(character.isalpha() for character in word)
        has_leet_character = any(character in LEETSPEAK_MAP for character in word)
        if has_letter and has_leet_character:
            word = "".join(LEETSPEAK_MAP.get(character, character) for character in word)
        resolved.append(word)
    return " ".join(resolved)


def despace_letters(text: str) -> str:
    """Collapse runs of 3+ single-character tokens back into one word."""

    return _SINGLE_CHAR_RUN.sub(
        lambda match: _RUN_SEPARATORS.sub("", match.group(0)), text
    )


def deobfuscated_view(text: str) -> str:
    """Apply both conservative transforms, leetspeak first, then despacing."""

    return despace_letters(deobfuscate_leetspeak(text))
