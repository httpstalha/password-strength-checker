"""Roman Urdu summary strings for sharing / display."""
from __future__ import annotations

_SCORE_URDU = {
    0: "bohat kamzor",
    1: "kamzor",
    2: "theek thaak",
    3: "mazboot",
    4: "bohat mazboot",
}


def roman_urdu_summary(report: dict) -> str:
    """One-paragraph Roman Urdu summary of an analysis report dict."""
    score = report["score"]
    lines = [
        f"Password ki taqat: {score}/4 ({_SCORE_URDU.get(score, '')}) — "
        f"lambai {report['length']} characters, effective entropy "
        f"{report['effective_bits']:.0f} bits.",
    ]
    fast = report["crack_times"]["offline_fast_hash"]["display"]
    lines.append(f"Agar password leak ho jaye to tez GPU hamlay mein takreeban {fast} lag sakta hai.")
    if report["feedback"]:
        lines.append("Khaami: " + report["feedback"][0])
    if report["suggestions"]:
        lines.append("Behtari: " + report["suggestions"][0])
    lines.append("Note: yeh check mukammal offline hota hai; password kahin bheja ya save nahi hota.")
    return "\n".join(lines)
