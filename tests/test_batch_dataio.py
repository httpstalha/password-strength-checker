from pathlib import Path

import pytest

from passcheck.batch import analyze_batch
from passcheck.dataio import read_passwords_csv, write_rows_csv
from passcheck.sample import sample_rows

ROOT = Path(__file__).resolve().parent.parent


def test_batch_empty():
    result = analyze_batch([])
    assert result["count"] == 0
    assert result["reused_percent"] == 0.0


def test_batch_distribution_sums_to_count():
    passwords = ["pakistan123", "qwerty123", "velvet-harbor-lantern-meadow-42",
                 "Xk9#mQ2$vL8!pR4&zN7@", "BlueTiger#47"]
    result = analyze_batch(passwords)
    assert sum(result["score_distribution"].values()) == len(passwords)
    assert result["count"] == len(passwords)


def test_batch_never_echoes_full_passwords():
    passwords = ["pakistan123", "mySecretPass99", "velvet-harbor-lantern-meadow-42"]
    result = analyze_batch(passwords)
    for pw in passwords:
        assert pw not in str(result)


def test_batch_reuse_detection():
    result = analyze_batch(["pakistan123", "pakistan123", "Xk9#mQ2$vL8!pR4&", "qwerty123"])
    assert result["reused_count"] == 2
    assert result["reused_percent"] == 50.0


def test_batch_no_reuse():
    result = analyze_batch(["pakistan123", "qwerty123", "Xk9#mQ2$vL8!pR4&"])
    assert result["reused_percent"] == 0.0


def test_batch_weak_percent_and_patterns():
    result = analyze_batch(["pakistan123", "qwerty123", "velvet-harbor-lantern-meadow-copper-42"])
    assert result["weak_percent"] > 50
    kinds = {p["kind"] for p in result["weakest_patterns"]}
    assert "common_password" in kinds or "keyboard_walk" in kinds


def test_batch_weakest_masked_sorted():
    result = analyze_batch(["velvet-harbor-lantern-meadow-copper-42", "pakistan123"])
    assert result["weakest_masked"][0]["masked_password"].startswith("p")
    assert result["weakest_masked"][0]["score"] <= 1


def test_sample_csv_readable():
    rows = read_passwords_csv(ROOT / "data" / "sample_passwords.csv")
    assert len(rows) >= 20
    assert all(r["password"] and r["category"] for r in rows)


def test_csv_round_trip(tmp_path):
    path = tmp_path / "out.csv"
    write_rows_csv(path, [{"password": "fake123", "category": "common"}],
                   ["password", "category"])
    rows = read_passwords_csv(path)
    assert rows == [{"password": "fake123", "category": "common"}]


def test_csv_missing_password_column_rejected(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text("name,category\nx,common\n", encoding="utf-8")
    with pytest.raises(ValueError):
        read_passwords_csv(path)


def test_csv_skips_blank_rows(tmp_path):
    path = tmp_path / "blank.csv"
    path.write_text("password,category\nfake123,common\n,common\n", encoding="utf-8")
    assert len(read_passwords_csv(path)) == 1


def test_sample_rows_have_categories():
    rows = sample_rows()
    categories = {r["category"] for r in rows}
    assert {"common", "passphrase", "random"} <= categories
    assert all(r["password"] for r in rows)


def test_sample_batch_aggregate():
    rows = read_passwords_csv(ROOT / "data" / "sample_passwords.csv")
    result = analyze_batch([r["password"] for r in rows])
    assert result["count"] == len(rows)
    assert result["score_distribution"]["4"] >= 4
    assert result["score_distribution"]["0"] >= 10
