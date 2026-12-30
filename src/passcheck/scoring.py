"""0-4 score, label and human feedback from effective bits + patterns."""
from __future__ import annotations

from .models import Pattern

LABELS = {
    0: "Very weak",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very strong",
}

# Effective-bits thresholds for scores 1..4.
THRESHOLDS = [(80.0, 4), (55.0, 3), (38.0, 2), (28.0, 1)]


def score_from_bits(effective_bits: float) -> int:
    for threshold, score in THRESHOLDS:
        if effective_bits >= threshold:
            return score
    return 0


_PATTERN_FEEDBACK = {
    "common_password": "Yeh sab se aam passwords mein se hai — attacker sab se pehle yahi try karta hai.",
    "dictionary": "Is mein dictionary ka lafz hai; aise lafz guess karna aasan hota hai.",
    "sequence": "Is mein abc/123 jaisi sequence hai, jo foran pakri jati hai.",
    "keyboard_walk": "Is mein keyboard walk hai (qwerty/asdf jaisa), jo aam pattern hai.",
    "repeat": "Ek hi hissa dohraaya gaya hai, is se password lamba lagta hai magar mazboot nahi hota.",
    "date": "Is mein saal/tareekh hai; janam saal guess karna bohat aasan hai.",
    "personal_info": "Is mein aap ki zaati maloomat hai (naam/shehar/number) — jo aap ko janta hai woh guess kar sakta hai.",
}


def feedback_for(patterns: list[Pattern], length: int, score: int) -> list[str]:
    """Roman Urdu feedback, one line per distinct problem found."""
    out: list[str] = []
    seen: set[str] = set()
    for p in patterns:
        if p.kind not in seen and p.kind in _PATTERN_FEEDBACK:
            seen.add(p.kind)
            out.append(_PATTERN_FEEDBACK[p.kind])
    if length < 8:
        out.append("Password bohat chhota hai; kam az kam 12 characters rakhein.")
    elif length < 12:
        out.append("Password thora aur lamba karein; lambai sab se zyada farq dalti hai.")
    if score >= 3 and not out:
        out.append("Yeh password mazboot hai. Har account ke liye alag password rakhein.")
    return out
