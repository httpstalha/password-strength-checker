"""Improvement suggestions plus secure generators (``secrets`` module)."""
from __future__ import annotations

import secrets
import string

from .entropy import charset_classes
from .models import Pattern
from .wordlists import PASSPHRASE_WORDS


def improvement_suggestions(password: str, patterns: list[Pattern], score: int) -> list[str]:
    out: list[str] = []
    kinds = {p.kind for p in patterns}
    if len(password) < 12:
        out.append("Lambai barhaein: 4-5 random alfaaz ki passphrase banaein, masalan 'neela-darwaza-baarish-kitaab-7'.")
    if "dictionary" in kinds or "common_password" in kinds:
        out.append("Ek akele dictionary lafz par bharosa na karein; kai ghair-mutaliq alfaaz jodein.")
    if "personal_info" in kinds or "date" in kinds:
        out.append("Naam, shehar, mobile number aur janam saal password mein kabhi na rakhein.")
    if "keyboard_walk" in kinds or "sequence" in kinds:
        out.append("qwerty/abc123 jaisay pattern hata dein; woh lambai ka faida khatam kar dete hain.")
    if "repeat" in kinds:
        out.append("Dohraaye gaye hissay ki jagah naye random characters/alfaaz rakhein.")
    classes = charset_classes(password)
    if score < 3 and not classes["symbols"]:
        out.append("Ek symbol ya space shamil karne se guessing mushkil hoti hai.")
    if score < 3 and not classes["uppercase"]:
        out.append("Kuch haroof baray (capital) kar dein, magar sirf pehla harf nahi.")
    if score >= 3:
        out.append("Isay password manager mein save karein aur har account par alag password istemal karein.")
    out.append("Har account ke liye alag password rakhein; ek leak ho to baqi mehfooz rahein.")
    # De-duplicate while keeping order.
    return list(dict.fromkeys(out))


def generate_passphrase(words: int = 5, separator: str = "-",
                        capitalize: bool = False, add_digit: bool = True) -> str:
    """Random passphrase from the embedded wordlist via ``secrets``."""
    if words < 3:
        raise ValueError("passphrase needs at least 3 words")
    chosen = [secrets.choice(PASSPHRASE_WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    phrase = separator.join(chosen)
    if add_digit:
        phrase += separator + str(secrets.randbelow(90) + 10)
    return phrase


def generate_password(length: int = 16, symbols: bool = True) -> str:
    """Random password via ``secrets``, guaranteeing every class appears."""
    if length < 8:
        raise ValueError("password length must be at least 8")
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        pools.append("!@#$%^&*()-_=+[]{}<>?")
    alphabet = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    # Fisher-Yates shuffle with a CSPRNG so guaranteed chars are not upfront.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)
