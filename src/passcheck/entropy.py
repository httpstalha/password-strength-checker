"""Entropy estimation: charset entropy minus pattern penalties."""
from __future__ import annotations

import math
import string

from .models import Pattern


def charset_size(password: str) -> int:
    """Size of the character pool the password draws from."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += 32
    if any(c == " " for c in password):
        size += 1
    if any(ord(c) > 127 for c in password):
        size += 50
    return size


def charset_classes(password: str) -> dict[str, bool]:
    return {
        "lowercase": any(c in string.ascii_lowercase for c in password),
        "uppercase": any(c in string.ascii_uppercase for c in password),
        "digits": any(c in string.digits for c in password),
        "symbols": any(c in string.punctuation for c in password),
        "space": " " in password,
    }


def raw_entropy_bits(password: str) -> float:
    """Naive entropy if every character were chosen uniformly at random."""
    size = charset_size(password)
    if size <= 1 or not password:
        return 0.0
    return len(password) * math.log2(size)


def effective_bits(password: str, accepted_patterns: list[Pattern]) -> float:
    """Raw entropy with each pattern's over-counted bits removed.

    A pattern spanning k characters would naively count as
    ``k * log2(charset)`` bits; it really contributes only its
    ``token_bits``, so the difference is subtracted.
    """
    if not password:
        return 0.0
    size = charset_size(password)
    bits_per_char = math.log2(size) if size > 1 else 0.0
    penalty = sum(
        max(0.0, (p.end - p.start) * bits_per_char - p.token_bits)
        for p in accepted_patterns
    )
    return max(1.0, raw_entropy_bits(password) - penalty)
