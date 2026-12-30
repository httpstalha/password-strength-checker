import pytest

from passcheck.patterns import (
    find_all_patterns,
    find_common,
    find_dates,
    find_dictionary,
    find_keyboard_walks,
    find_personal,
    find_repeats,
    find_sequences,
    personal_tokens,
    resolve_overlaps,
)
from passcheck.wordlists import COMMON_PASSWORDS, leet_normalize


def kinds(patterns):
    return {p.kind for p in patterns}


@pytest.mark.parametrize("pw", ["pakistan123", "karachi123", "password", "iloveyou",
                                "cricket123", "123456", "letmein", "zxcvbnm"])
def test_common_passwords_detected(pw):
    assert find_common(pw)


@pytest.mark.parametrize("pw", ["Xk9#mQ2$vL8!", "velvet-harbor-lantern-42"])
def test_uncommon_not_flagged_common(pw):
    assert not find_common(pw)


def test_common_list_size_and_pakistan_entries():
    assert len(COMMON_PASSWORDS) >= 300
    for word in ("pakistan", "karachi", "lahore", "cricket", "islamabad"):
        assert word in COMMON_PASSWORDS


@pytest.mark.parametrize("pw,word", [
    ("sunshine99", "sunshine"), ("myTiger!x", "tiger"),
    ("xxpakistanxx", "pakistan"), ("BlueOcean7", "ocean"),
])
def test_dictionary_words_found(pw, word):
    assert word in {p.token.lower() for p in find_dictionary(pw)}


@pytest.mark.parametrize("pw", ["p@k1st@n", "P@ssw0rd!", "sunsh1ne", "cr1cket99"])
def test_leetspeak_dictionary_detected(pw):
    assert "dictionary" in kinds(find_dictionary(pw))


def test_leet_normalize():
    assert leet_normalize("P@k1st@n") == "pakistan"
    assert leet_normalize("h3ll0") == "hello"


@pytest.mark.parametrize("pw", ["abcXYZ9", "xyzabc", "pass321word", "a123456z", "98765ab"])
def test_sequences_detected(pw):
    assert find_sequences(pw)


@pytest.mark.parametrize("pw", ["axbycz", "p9k2m7", "qwplmz"])
def test_no_false_sequences(pw):
    assert not find_sequences(pw)


@pytest.mark.parametrize("pw", ["qwerty99", "asdfgh", "zxcvbn", "poiuyt", "lkjhgf"])
def test_keyboard_walks_detected(pw):
    assert find_keyboard_walks(pw)


@pytest.mark.parametrize("pw", ["aaaa1111", "abcabcabc", "xyxyxyxy", "passssword", "zzabcabc9"])
def test_repeats_detected(pw):
    assert find_repeats(pw)


@pytest.mark.parametrize("pw", ["ahmed1998", "born2024!", "x15/08/1998y", "1998-08-15x"])
def test_dates_detected(pw):
    assert find_dates(pw)


def test_no_date_in_random():
    assert not find_dates("Xk9#mQ2$vL8!")


def test_personal_info_detected():
    patterns = find_personal("TalhaBahawalpur99", ["Muhammad Talha Mazhar", "Bahawalpur"])
    assert kinds(patterns) == {"personal_info"}
    assert len(patterns) >= 2


def test_personal_phone_fragment():
    assert find_personal("call4567now", ["03001234567"])


def test_personal_none_without_inputs():
    assert find_personal("Talha123", None) == []
    assert find_personal("Talha123", []) == []


def test_personal_tokens_splitting():
    tokens = personal_tokens(["Muhammad Talha", "0300-1234567"])
    assert "talha" in tokens and "muhammad" in tokens
    assert "4567" in tokens


def test_find_all_sorted_by_position():
    patterns = find_all_patterns("pakistan123")
    starts = [p.start for p in patterns]
    assert starts == sorted(starts)


def test_resolve_overlaps_no_double_penalty():
    patterns = find_all_patterns("qwerty123")
    accepted = resolve_overlaps(patterns, 5.0)
    for i, a in enumerate(accepted):
        for b in accepted[i + 1:]:
            assert a.end <= b.start or b.end <= a.start


def test_pattern_spans_within_password():
    pw = "AhmedKarachi1998!"
    for p in find_all_patterns(pw, ["Ahmed", "Karachi"]):
        assert 0 <= p.start < p.end <= len(pw)
        assert pw[p.start:p.end] == p.token
