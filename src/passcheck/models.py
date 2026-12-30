"""Dataclasses shared across the package."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Pattern:
    """One predictable chunk found inside a password.

    ``token`` is the matched text; it is only ever shown back to the person
    who typed the password, never logged or stored. ``token_bits`` is how
    much guessing work the chunk really represents (a dictionary word is
    worth far less than its character count suggests).
    """

    kind: str
    token: str
    start: int
    end: int
    token_bits: float
    detail: str = ""

    def to_dict(self, *, mask_token: bool = False) -> dict:
        token = mask(self.token) if mask_token else self.token
        return {
            "kind": self.kind,
            "token": token,
            "start": self.start,
            "end": self.end,
            "detail": self.detail,
        }


@dataclass
class Analysis:
    length: int
    charset_size: int
    raw_entropy_bits: float
    effective_bits: float
    score: int
    label: str
    patterns: list[Pattern] = field(default_factory=list)
    feedback: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


def mask(password: str) -> str:
    """Mask a password for display: first character + length only."""
    if not password:
        return "(empty)"
    if len(password) == 1:
        return "*"
    return f"{password[0]}{'*' * (len(password) - 1)}"
