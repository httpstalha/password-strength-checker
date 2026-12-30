"""Guesses estimate and crack time under four attacker scenarios."""
from __future__ import annotations

# Guesses per second an attacker can sustain in each scenario.
SCENARIOS: dict[str, dict] = {
    "online_throttled": {
        "label": "Online, rate-limited (login page with lockout)",
        "guesses_per_second": 100 / 3600,
    },
    "online_unthrottled": {
        "label": "Online, no rate limit",
        "guesses_per_second": 10.0,
    },
    "offline_slow_hash": {
        "label": "Offline, slow hash (bcrypt/argon2)",
        "guesses_per_second": 1e4,
    },
    "offline_fast_hash": {
        "label": "Offline, fast hash / GPU rig (MD5/SHA-1)",
        "guesses_per_second": 1e10,
    },
}


def guesses_from_bits(effective_bits: float) -> float:
    """Expected guesses to hit the password: half the effective space."""
    return max(1.0, 2.0 ** (effective_bits - 1))


def humanize_seconds(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    units = [
        ("century", 100 * 365.25 * 24 * 3600),
        ("year", 365.25 * 24 * 3600),
        ("month", 30.44 * 24 * 3600),
        ("day", 24 * 3600),
        ("hour", 3600),
        ("minute", 60),
        ("second", 1),
    ]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "century" and value > 1000:
                return "thousands of centuries"
            rounded = int(round(value)) if value < 100 else int(value)
            plural = "ies" if name == "century" and rounded != 1 else ("s" if rounded != 1 else "")
            stem = "centur" if name == "century" else name
            return f"{rounded:,} {stem}{plural}"
    return "less than a second"


def crack_times(effective_bits: float) -> dict[str, dict]:
    guesses = guesses_from_bits(effective_bits)
    out: dict[str, dict] = {}
    for key, scenario in SCENARIOS.items():
        seconds = guesses / scenario["guesses_per_second"]
        out[key] = {
            "label": scenario["label"],
            "guesses_per_second": scenario["guesses_per_second"],
            "seconds": seconds,
            "display": humanize_seconds(seconds),
        }
    return out
