"""Orchestrates the full analysis report for one password."""
from __future__ import annotations

import math

from .cracktime import crack_times, guesses_from_bits
from .entropy import charset_classes, charset_size, effective_bits, raw_entropy_bits
from .messages import roman_urdu_summary
from .models import mask
from .patterns import find_all_patterns, resolve_overlaps
from .scoring import LABELS, feedback_for, score_from_bits
from .suggestions import improvement_suggestions

PRIVACY_NOTE = (
    "Fully offline analysis: the password is never stored, logged or "
    "sent over the network."
)


def analyze_password(password: str, user_inputs: list[str] | None = None) -> dict:
    """Return the full strength report dict for *password*.

    ``user_inputs`` are optional personal tokens (name, city, phone) checked
    against the password. The report contains only a masked password.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    patterns = find_all_patterns(password, user_inputs)
    size = charset_size(password)
    bits_per_char = math.log2(size) if size > 1 else 0.0
    accepted = resolve_overlaps(patterns, bits_per_char)
    # A whole-password common match caps everything else.
    if any(p.kind == "common_password" for p in patterns):
        accepted = [p for p in accepted if p.kind == "common_password"] or accepted
    eff = effective_bits(password, accepted) if password else 0.0
    if any(p.kind == "personal_info" for p in accepted):
        eff = min(eff, 30.0)
    score = score_from_bits(eff) if password else 0
    if any(p.kind == "common_password" for p in accepted):
        score = min(score, 1)
    report = {
        "masked_password": mask(password),
        "length": len(password),
        "charset_size": size,
        "character_classes": charset_classes(password),
        "raw_entropy_bits": round(raw_entropy_bits(password), 2),
        "effective_bits": round(eff, 2),
        "score": score,
        "label": LABELS[score],
        # Tokens are masked: a report must never echo the password back.
        "patterns": [p.to_dict(mask_token=True) for p in accepted],
        "guesses_estimate": guesses_from_bits(eff),
        "crack_times": crack_times(eff),
        "feedback": feedback_for(accepted, len(password), score),
        "suggestions": improvement_suggestions(password, accepted, score),
        "privacy_note": PRIVACY_NOTE,
    }
    report["roman_urdu_summary"] = roman_urdu_summary(report)
    return report


def policy_check(password: str, min_length: int = 12, min_score: int = 2,
                 user_inputs: list[str] | None = None) -> dict:
    """Check a password against a simple length + score policy."""
    report = analyze_password(password, user_inputs)
    reasons: list[str] = []
    if report["length"] < min_length:
        reasons.append(f"lambai kam az kam {min_length} characters honi chahiye")
    if report["score"] < min_score:
        reasons.append(f"score kam az kam {min_score}/4 hona chahiye (abhi {report['score']}/4 hai)")
    if any(p["kind"] == "common_password" for p in report["patterns"]):
        reasons.append("yeh aam password hai, istemal na karein")
    if any(p["kind"] == "personal_info" for p in report["patterns"]):
        reasons.append("zaati maloomat password mein hai")
    return {
        "accepted": not reasons,
        "reasons": reasons,
        "score": report["score"],
        "length": report["length"],
        "masked_password": report["masked_password"],
    }
