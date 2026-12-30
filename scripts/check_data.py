"""Validate the sample CSV and embedded wordlists (offline, no secrets)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from passcheck.batch import analyze_batch  # noqa: E402
from passcheck.dataio import read_passwords_csv  # noqa: E402
from passcheck.wordlists import COMMON_PASSWORDS, DICTIONARY_WORDS, PASSPHRASE_WORDS  # noqa: E402


def main() -> int:
    rows = read_passwords_csv(ROOT / "data" / "sample_passwords.csv")
    assert rows, "sample CSV is empty"
    assert all(r["category"] for r in rows), "every sample row needs a category"
    assert len(COMMON_PASSWORDS) >= 300, f"common list too small: {len(COMMON_PASSWORDS)}"
    assert len(PASSPHRASE_WORDS) >= 200, f"passphrase pool too small: {len(PASSPHRASE_WORDS)}"
    assert "pakistan" in COMMON_PASSWORDS and "karachi" in DICTIONARY_WORDS
    stats = analyze_batch([r["password"] for r in rows])
    print(f"Sample rows: {len(rows)}  score distribution: {stats['score_distribution']}")
    print(f"Common passwords embedded: {len(COMMON_PASSWORDS)}  "
          f"dictionary words: {len(DICTIONARY_WORDS)}  "
          f"passphrase words: {len(PASSPHRASE_WORDS)}")
    print("check_data: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
