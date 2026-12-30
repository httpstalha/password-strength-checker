import string

import pytest

from passcheck.analyzer import analyze_password
from passcheck.cracktime import SCENARIOS, crack_times, guesses_from_bits, humanize_seconds
from passcheck.suggestions import (
    generate_passphrase,
    generate_password,
    improvement_suggestions,
)
from passcheck.patterns import find_all_patterns
from passcheck.wordlists import PASSPHRASE_WORDS


def test_scenarios_complete_and_ordered_by_speed():
    rates = [s["guesses_per_second"] for s in SCENARIOS.values()]
    assert rates == sorted(rates)
    assert set(SCENARIOS) == {
        "online_throttled", "online_unthrottled",
        "offline_slow_hash", "offline_fast_hash",
    }


def test_guesses_from_bits():
    assert guesses_from_bits(1) == 1.0
    assert guesses_from_bits(11) == 1024.0
    assert guesses_from_bits(21) > guesses_from_bits(11)


@pytest.mark.parametrize("seconds,text", [
    (0.2, "less than a second"), (30, "30 seconds"), (90, "2 minutes"),
    (7200, "2 hours"), (86400 * 3, "3 days"), (86400 * 400, "1 year"),
])
def test_humanize_seconds(seconds, text):
    assert humanize_seconds(seconds) == text


def test_crack_times_faster_scenario_is_quicker():
    times = crack_times(50)
    assert (times["offline_fast_hash"]["seconds"]
            < times["offline_slow_hash"]["seconds"]
            < times["online_unthrottled"]["seconds"]
            < times["online_throttled"]["seconds"])


def test_weak_password_cracks_fast_offline():
    report = analyze_password("pakistan123")
    assert report["crack_times"]["offline_fast_hash"]["seconds"] < 60


def test_strong_password_cracks_slow_offline():
    report = analyze_password("velvet-harbor-lantern-meadow-copper-42")
    assert report["crack_times"]["offline_fast_hash"]["seconds"] > 86400 * 365


@pytest.mark.parametrize("words", [3, 4, 5, 6, 8])
def test_passphrase_word_count(words):
    phrase = generate_passphrase(words=words, add_digit=False)
    parts = phrase.split("-")
    assert len(parts) == words
    assert all(p in PASSPHRASE_WORDS for p in parts)


def test_passphrase_options():
    phrase = generate_passphrase(words=4, separator="_", capitalize=True, add_digit=True)
    parts = phrase.split("_")
    assert len(parts) == 5 and parts[-1].isdigit()
    assert all(p[:1].isupper() for p in parts[:-1])


def test_passphrase_too_few_words_rejected():
    with pytest.raises(ValueError):
        generate_passphrase(words=2)


def test_generated_passphrases_are_strong():
    for _ in range(10):
        assert analyze_password(generate_passphrase(words=5))["score"] >= 3


def test_passphrases_are_random():
    assert len({generate_passphrase() for _ in range(20)}) > 15


@pytest.mark.parametrize("length", [8, 12, 16, 24, 32])
def test_generated_password_length_and_classes(length):
    pw = generate_password(length=length)
    assert len(pw) == length
    assert any(c in string.ascii_lowercase for c in pw)
    assert any(c in string.ascii_uppercase for c in pw)
    assert any(c in string.digits for c in pw)
    assert any(c in string.punctuation for c in pw)


def test_generated_password_without_symbols():
    pw = generate_password(length=16, symbols=False)
    assert all(c.isalnum() for c in pw)


def test_generated_password_too_short_rejected():
    with pytest.raises(ValueError):
        generate_password(length=7)


def test_generated_passwords_are_strong_and_random():
    generated = [generate_password(length=16) for _ in range(10)]
    assert len(set(generated)) == 10
    assert all(analyze_password(pw)["score"] >= 3 for pw in generated)


def test_suggestions_for_personal_info():
    patterns = find_all_patterns("Talha1998", ["Talha"])
    suggestions = improvement_suggestions("Talha1998", patterns, 0)
    assert any("janam saal" in s or "zaati" in s.lower() or "Naam" in s for s in suggestions)


def test_suggestions_always_include_unique_per_account():
    suggestions = improvement_suggestions("Xk9#mQ2$vL8!pR4&", [], 4)
    assert any("alag password" in s for s in suggestions)
