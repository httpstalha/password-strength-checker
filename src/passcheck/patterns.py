"""Pattern detectors: the predictable chunks attackers try first.

Each detector returns :class:`~passcheck.models.Pattern` objects carrying a
``token_bits`` estimate — how much guessing work that chunk really adds.
A dictionary word, a keyboard walk or a birth year adds very little, however
long it looks.
"""
from __future__ import annotations

import re

from .models import Pattern
from .wordlists import COMMON_PASSWORDS, DICTIONARY_WORDS, KEYBOARD_ROWS, PAKISTAN_WORDS, leet_normalize

_MIN_WORD = 4


def find_common(password: str) -> list[Pattern]:
    """Whole password (or its base before trailing digits/symbols) is common."""
    lower = password.lower()
    normalized = leet_normalize(password)
    base = re.sub(r"[^a-z]+$", "", normalized)
    for candidate in (lower, normalized, base):
        if candidate and candidate in COMMON_PASSWORDS:
            return [Pattern("common_password", password, 0, len(password), 8.0,
                            "yeh aam istemal honay wala password hai")]
    return []


def find_dictionary(password: str) -> list[Pattern]:
    """Dictionary words inside the password, incl. leetspeak spellings."""
    lower = password.lower()
    normalized = leet_normalize(password)
    found: list[Pattern] = []
    seen: set[tuple[int, int]] = set()
    for word in DICTIONARY_WORDS:
        if len(word) < _MIN_WORD:
            continue
        for haystack, leet in ((lower, False), (normalized, True)):
            start = haystack.find(word)
            while start != -1:
                span = (start, start + len(word))
                if span not in seen:
                    seen.add(span)
                    bits = 11.0 if word in PAKISTAN_WORDS else 14.0
                    detail = "dictionary word" + (" (leetspeak spelling)" if leet and lower[start:span[1]] != word else "")
                    found.append(Pattern("dictionary", password[start:span[1]], start, span[1], bits, detail))
                start = haystack.find(word, start + 1)
    return found


def _runs(password: str, alphabet: str) -> list[tuple[int, int, bool]]:
    """Maximal ascending/descending runs of length >= 3 within *alphabet*."""
    pos = {ch: i for i, ch in enumerate(alphabet)}
    runs: list[tuple[int, int, bool]] = []
    i = 0
    lower = password.lower()
    while i < len(lower):
        if lower[i] not in pos:
            i += 1
            continue
        for step, ascending in ((1, True), (-1, False)):
            j = i
            while (j + 1 < len(lower) and lower[j + 1] in pos
                   and pos[lower[j + 1]] - pos[lower[j]] == step):
                j += 1
            if j - i + 1 >= 3:
                runs.append((i, j + 1, ascending))
                i = j
                break
        i += 1
    return runs


def find_sequences(password: str) -> list[Pattern]:
    """Alphabet/number sequences such as abc, xyz or 321."""
    out = []
    for alphabet in ("abcdefghijklmnopqrstuvwxyz", "0123456789"):
        for start, end, ascending in _runs(password, alphabet):
            out.append(Pattern("sequence", password[start:end], start, end,
                               4.0 + (end - start) * 0.5,
                               "sequence (" + ("ascending" if ascending else "descending") + ")"))
    return out


def find_keyboard_walks(password: str) -> list[Pattern]:
    """Keyboard walks such as qwerty, asdf or 1q2w-style row runs."""
    out = []
    for row in KEYBOARD_ROWS:
        for start, end, _ in _runs(password, row) + _runs(password, row[::-1]):
            if end - start >= 3:
                out.append(Pattern("keyboard_walk", password[start:end], start, end,
                                   5.0 + (end - start) * 0.5, "keyboard walk"))
    # De-duplicate identical spans (number row is also a digit sequence).
    unique: dict[tuple[int, int], Pattern] = {}
    for p in out:
        unique.setdefault((p.start, p.end), p)
    return list(unique.values())


def find_repeats(password: str) -> list[Pattern]:
    """Repeated characters (aaa) and repeated blocks (abcabcabc)."""
    out: list[Pattern] = []
    for m in re.finditer(r"(.)\1{2,}", password):
        out.append(Pattern("repeat", m.group(0), m.start(), m.end(), 3.0,
                           "ek hi character bar bar"))
    lower = password.lower()
    n = len(lower)
    for unit_len in range(2, n // 2 + 1):
        unit = lower[:unit_len]
        reps = 1
        while lower[unit_len * reps: unit_len * (reps + 1)] == unit:
            reps += 1
        if reps >= 2 and unit_len * reps >= 6:
            out.append(Pattern("repeat", password[: unit_len * reps], 0, unit_len * reps,
                               4.0 + unit_len * 2.0, "dohraaya gaya hissa (repeated block)"))
            break
    # Repeated block anywhere (not only at the start), e.g. xyabcabc9.
    for m in re.finditer(r"(.{2,6})\1+", lower):
        if m.start() != 0:
            out.append(Pattern("repeat", password[m.start():m.end()], m.start(), m.end(),
                               4.0 + len(m.group(1)) * 2.0, "dohraaya gaya hissa (repeated block)"))
    return out


_YEAR = re.compile(r"(?:19|20)\d{2}")
_DATE = re.compile(r"\b(?:0?[1-9]|[12]\d|3[01])[/.\-]?(?:0?[1-9]|1[0-2])[/.\-]?(?:19|20)\d{2}\b|\b(?:19|20)\d{2}[/.\-]?(?:0?[1-9]|1[0-2])[/.\-]?(?:0?[1-9]|[12]\d|3[01])\b")


def find_dates(password: str) -> list[Pattern]:
    """Years (1998, 2024) and full dates — attackers try these early."""
    out: list[Pattern] = []
    date_spans = []
    for m in _DATE.finditer(password):
        date_spans.append((m.start(), m.end()))
        out.append(Pattern("date", m.group(0), m.start(), m.end(), 12.0, "tareekh (date)"))
    for m in _YEAR.finditer(password):
        if any(s <= m.start() and m.end() <= e for s, e in date_spans):
            continue
        out.append(Pattern("date", m.group(0), m.start(), m.end(), 7.0, "saal (year)"))
    return out


def personal_tokens(user_inputs: list[str] | None) -> list[str]:
    """Split user-supplied personal info (name, city, phone) into tokens."""
    tokens: list[str] = []
    for item in user_inputs or []:
        for tok in re.split(r"[^A-Za-z0-9]+", str(item)):
            if len(tok) >= 3:
                tokens.append(tok.lower())
        digits = re.sub(r"\D", "", str(item))
        if len(digits) >= 4:
            tokens.append(digits)
            tokens.append(digits[-4:])
    return sorted(set(tokens), key=len, reverse=True)


def find_personal(password: str, user_inputs: list[str] | None) -> list[Pattern]:
    """Personal-info tokens (name/city/phone fragments) inside the password."""
    if not user_inputs:
        return []
    lower = password.lower()
    normalized = leet_normalize(password)
    out: list[Pattern] = []
    for tok in personal_tokens(user_inputs):
        for haystack in (lower, normalized):
            start = haystack.find(tok)
            if start != -1:
                out.append(Pattern("personal_info", password[start:start + len(tok)],
                                   start, start + len(tok), 4.0,
                                   "zaati maloomat (personal info)"))
                break
    return out


def find_all_patterns(password: str, user_inputs: list[str] | None = None) -> list[Pattern]:
    """Run every detector and return patterns sorted by position."""
    patterns: list[Pattern] = []
    patterns += find_common(password)
    patterns += find_personal(password, user_inputs)
    patterns += find_dictionary(password)
    patterns += find_sequences(password)
    patterns += find_keyboard_walks(password)
    patterns += find_repeats(password)
    patterns += find_dates(password)
    return sorted(patterns, key=lambda p: (p.start, -(p.end - p.start)))


def resolve_overlaps(patterns: list[Pattern], bits_per_char: float) -> list[Pattern]:
    """Keep the most damaging (largest-penalty) non-overlapping patterns.

    Overlapping detections (e.g. ``qwerty`` is both a dictionary entry and a
    keyboard walk) must not be penalised twice.
    """
    def penalty(p: Pattern) -> float:
        return max(0.0, (p.end - p.start) * bits_per_char - p.token_bits)

    accepted: list[Pattern] = []
    for p in sorted(patterns, key=penalty, reverse=True):
        if any(p.start < a.end and a.start < p.end for a in accepted):
            continue
        accepted.append(p)
    return sorted(accepted, key=lambda p: p.start)
