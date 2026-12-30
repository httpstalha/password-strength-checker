import pytest

from passcheck.analyzer import analyze_password


@pytest.fixture
def weak_passwords():
    return ["pakistan123", "qwerty123", "password1", "ahmed1998", "123456789"]


@pytest.fixture
def strong_passwords():
    return [
        "velvet-harbor-lantern-meadow-copper-42",
        "Xk9#mQ2$vL8!pR4&zN7@",
        "correct-horse-battery-staple-7",
    ]


@pytest.fixture
def analyze():
    return analyze_password
