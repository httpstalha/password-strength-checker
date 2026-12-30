"""Batch analysis with aggregate-only output (passwords always masked)."""
from __future__ import annotations

from collections import Counter

from .analyzer import analyze_password
from .models import mask


def analyze_batch(passwords: list[str]) -> dict:
    """Aggregate stats for a list of passwords.

    Returns score distribution, weakest pattern kinds, reuse percentage and
    masked weakest entries. Full passwords never appear in the output.
    """
    if not passwords:
        return {
            "count": 0,
            "score_distribution": {str(s): 0 for s in range(5)},
            "average_score": 0.0,
            "average_effective_bits": 0.0,
            "weakest_patterns": [],
            "reused_count": 0,
            "reused_percent": 0.0,
            "weak_percent": 0.0,
            "weakest_masked": [],
        }
    reports = [analyze_password(p) for p in passwords]
    distribution = Counter(r["score"] for r in reports)
    pattern_counts: Counter[str] = Counter()
    for r in reports:
        for kind in {p["kind"] for p in r["patterns"]}:
            pattern_counts[kind] += 1
    counts = Counter(passwords)
    reused = sum(c for c in counts.values() if c > 1)
    weakest = sorted(zip(passwords, reports), key=lambda pair: pair[1]["effective_bits"])[:5]
    return {
        "count": len(passwords),
        "score_distribution": {str(s): distribution.get(s, 0) for s in range(5)},
        "average_score": round(sum(r["score"] for r in reports) / len(reports), 2),
        "average_effective_bits": round(
            sum(r["effective_bits"] for r in reports) / len(reports), 2),
        "weakest_patterns": [
            {"kind": kind, "count": count}
            for kind, count in pattern_counts.most_common()
        ],
        "reused_count": reused,
        "reused_percent": round(100.0 * reused / len(passwords), 1),
        "weak_percent": round(
            100.0 * sum(1 for r in reports if r["score"] <= 1) / len(reports), 1),
        "weakest_masked": [
            {"masked_password": mask(p), "score": r["score"],
             "effective_bits": r["effective_bits"]}
            for p, r in weakest
        ],
    }
