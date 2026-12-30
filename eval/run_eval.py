"""Offline evaluation: known-weak passwords must score <= 1 and strong
passphrases/random passwords >= 3. Writes eval/results.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from passcheck.analyzer import analyze_password  # noqa: E402
from passcheck.models import mask  # noqa: E402

WEAK = [
    "pakistan123", "karachi123", "lahore123", "cricket123", "password",
    "password1", "P@ssw0rd!", "p@k1st@n", "qwerty123", "asdfghjkl",
    "123456789", "iloveyou", "ahmed1998", "fatima2020", "sunshine1",
    "summer2024", "aaaa1111", "abcabcabc", "letmein", "admin123",
    "babarazam56", "muhammad123", "zxcvbnm", "111111", "welcome123",
]

STRONG = [
    "correct-horse-battery-staple-7",
    "velvet-harbor-lantern-meadow-copper-42",
    "quartz-willow-harvest-canyon-ember-28",
    "marble-falcon-orchard-breeze-thunder-63",
    "Xk9#mQ2$vL8!pR4&zN7@",
    "Tr7!wZ3@qN9#sK5$bV8&",
    "neela-darwaza-baarish-kitaab-sitaara-9",
    "guitar-mosaic-lagoon-pebble-raven-31",
]


def main() -> int:
    cases = []
    for pw in WEAK:
        report = analyze_password(pw)
        cases.append({"masked": mask(pw), "expected": "<=1",
                      "score": report["score"], "pass": report["score"] <= 1})
    for pw in STRONG:
        report = analyze_password(pw)
        cases.append({"masked": mask(pw), "expected": ">=3",
                      "score": report["score"], "pass": report["score"] >= 3})
    passed = sum(1 for c in cases if c["pass"])
    result = {
        "total": len(cases),
        "passed": passed,
        "accuracy": round(passed / len(cases), 4) if cases else 0.0,
        "cases": cases,
    }
    out = Path(__file__).with_name("results.json")
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Eval: {passed}/{len(cases)} passed (accuracy {result['accuracy']:.2%})")
    for case in cases:
        if not case["pass"]:
            print(f"  FAIL {case['masked']} expected {case['expected']} got {case['score']}")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
