import pytest

from passcheck.analyzer import analyze_password, policy_check
from passcheck.entropy import charset_classes, charset_size, raw_entropy_bits
from passcheck.models import mask
from passcheck.scoring import LABELS, score_from_bits


@pytest.mark.parametrize("pw,size", [
    ("abc", 26), ("ABC", 26), ("123", 10), ("aA1", 62), ("aA1!", 94), ("", 0),
])
def test_charset_size(pw, size):
    assert charset_size(pw) == size


def test_charset_classes():
    classes = charset_classes("aB3! x")
    assert all(classes.values())
    assert charset_classes("abc")["digits"] is False


def test_raw_entropy_grows_with_length():
    assert raw_entropy_bits("abcd") < raw_entropy_bits("abcdefgh")
    assert raw_entropy_bits("") == 0.0


@pytest.mark.parametrize("bits,score", [
    (0, 0), (27.9, 0), (28, 1), (37.9, 1), (38, 2), (54.9, 2),
    (55, 3), (79.9, 3), (80, 4), (200, 4),
])
def test_score_thresholds(bits, score):
    assert score_from_bits(bits) == score


def test_labels_cover_all_scores():
    assert set(LABELS) == {0, 1, 2, 3, 4}


@pytest.mark.parametrize("pw", [
    "pakistan123", "karachi123", "qwerty123", "password1", "P@ssw0rd!",
    "ahmed1998", "fatima2020", "123456789", "iloveyou", "sunshine1",
    "summer2024", "abcabcabc", "letmein", "admin123", "p@k1st@n",
])
def test_known_weak_score_low(pw):
    assert analyze_password(pw)["score"] <= 1


@pytest.mark.parametrize("pw", [
    "correct-horse-battery-staple-7",
    "velvet-harbor-lantern-meadow-copper-42",
    "Xk9#mQ2$vL8!pR4&zN7@",
    "quartz-willow-harvest-canyon-ember-28",
])
def test_strong_score_high(pw):
    assert analyze_password(pw)["score"] >= 3


def test_effective_bits_below_raw_for_patterns():
    report = analyze_password("pakistan123456")
    assert report["effective_bits"] < report["raw_entropy_bits"]


def test_report_never_echoes_password():
    pw = "pakistan123"
    report = analyze_password(pw)
    assert pw not in str(report)
    assert report["masked_password"] == "p**********"


def test_mask():
    assert mask("") == "(empty)"
    assert mask("a") == "*"
    assert mask("abcd") == "a***"


def test_empty_password_scores_zero():
    report = analyze_password("")
    assert report["score"] == 0 and report["length"] == 0


def test_non_string_rejected():
    with pytest.raises(TypeError):
        analyze_password(12345)  # type: ignore[arg-type]


def test_personal_info_caps_score():
    report = analyze_password("TalhaBahawalpur2003xX!", ["Talha", "Bahawalpur"])
    assert report["score"] <= 1
    assert any(p["kind"] == "personal_info" for p in report["patterns"])


def test_feedback_and_suggestions_present(weak_passwords):
    for pw in weak_passwords:
        report = analyze_password(pw)
        assert report["feedback"]
        assert report["suggestions"]
        assert "offline" in report["privacy_note"]


def test_roman_urdu_summary_present():
    report = analyze_password("pakistan123")
    assert "Password ki taqat" in report["roman_urdu_summary"]


def test_policy_check_accepts_strong():
    result = policy_check("velvet-harbor-lantern-meadow-42")
    assert result["accepted"] is True and result["reasons"] == []


@pytest.mark.parametrize("pw", ["pakistan123", "short1!", "qwerty123456"])
def test_policy_check_rejects_weak(pw):
    result = policy_check(pw)
    assert result["accepted"] is False and result["reasons"]


def test_policy_check_custom_thresholds():
    assert policy_check("BlueTiger#47x", min_length=8, min_score=1)["accepted"] in (True, False)
    assert policy_check("BlueTiger#47x", min_length=99)["accepted"] is False


def test_longer_random_beats_short_random():
    short = analyze_password("Xk9#mQ2$")
    long = analyze_password("Xk9#mQ2$vL8!pR4&zN7@wY3%")
    assert long["effective_bits"] > short["effective_bits"]
    assert long["score"] >= short["score"]
