"""Clearly-fake sample dataset generator (for demos and tests)."""
from __future__ import annotations

import random

from .suggestions import generate_passphrase, generate_password

_FAKE_WEAK = [
    ("pakistan123", "common"), ("karachi123", "city"), ("cricket123", "common"),
    ("ahmed1998", "name_year"), ("fatima2020", "name_year"), ("qwerty123", "keyboard"),
    ("asdfghjkl", "keyboard"), ("123456789", "numeric"), ("password1", "common"),
    ("iloveyou2", "common"), ("lahore786", "city"), ("babarazam56", "name"),
    ("aaaa1111", "repeat"), ("abcabcabc", "repeat"), ("summer2024", "dictionary_year"),
    ("p@k1st@n", "leetspeak"), ("P@ssw0rd!", "leetspeak"), ("sunshine1", "dictionary"),
]


def sample_rows(seed: int = 42) -> list[dict]:
    """Deterministic fake sample rows with a category column."""
    rng = random.Random(seed)
    rows = [{"password": pw, "category": cat} for pw, cat in _FAKE_WEAK]
    for _ in range(6):
        rows.append({"password": generate_passphrase(words=5), "category": "passphrase"})
    for _ in range(6):
        rows.append({"password": generate_password(length=18), "category": "random"})
    rng.shuffle(rows)
    return rows
