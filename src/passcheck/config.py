"""Environment-based settings (all optional, sensible defaults)."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    project_name: str = "Password Strength Checker"
    min_length: int = 12
    min_score: int = 2
    passphrase_words: int = 5

    @classmethod
    def from_env(cls) -> "Settings":
        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, "") or default)
            except ValueError:
                return default

        return cls(
            project_name=os.environ.get("PASSCHECK_PROJECT_NAME", cls.project_name),
            min_length=_int("PASSCHECK_MIN_LENGTH", cls.min_length),
            min_score=_int("PASSCHECK_MIN_SCORE", cls.min_score),
            passphrase_words=_int("PASSCHECK_PASSPHRASE_WORDS", cls.passphrase_words),
        )


SETTINGS = Settings.from_env()
