"""Offline password strength estimate with plain-language feedback.

This is a quick heuristic, not a cracking-time model: it rewards length and
variety and penalises the patterns attackers try first.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass, field

# A short list of the passwords that top every breach list. The breach check
# catches far more; this keeps the offline mode honest about the worst ones.
COMMON = {
    "123456", "123456789", "12345678", "password", "qwerty", "12345", "123123",
    "111111", "1234567", "1234567890", "000000", "abc123", "password1", "iloveyou",
    "qwerty123", "admin", "welcome", "monkey", "dragon", "letmein", "football",
    "sunshine", "princess", "baseball", "master", "superman", "trustno1", "654321",
    "1q2w3e4r", "passw0rd", "zaq12wsx", "qwertyuiop", "asdfghjkl", "bangladesh",
}

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
LABELS = ("very weak", "weak", "fair", "strong", "very strong")


@dataclass
class Strength:
    score: int  # 0..4
    feedback: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return LABELS[self.score]


def _has_sequence(pw: str, length: int = 4) -> bool:
    lowered = pw.lower()
    alphabet = string.ascii_lowercase + " " + string.digits
    sources = (alphabet, alphabet[::-1]) + KEYBOARD_ROWS + tuple(r[::-1] for r in KEYBOARD_ROWS)
    return any(
        lowered[i:i + length] in src
        for i in range(len(lowered) - length + 1)
        for src in sources
    )


def _has_repeat(pw: str, length: int = 3) -> bool:
    return any(pw[i] * length == pw[i:i + length] for i in range(len(pw) - length + 1))


def estimate(password: str) -> Strength:
    feedback: list[str] = []
    if password.lower() in COMMON:
        return Strength(0, ["This is one of the most common passwords in the world."])

    classes = sum((
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))
    n = len(password)

    points = 0
    points += 1 if n >= 8 else 0
    points += 1 if n >= 12 else 0
    points += 1 if n >= 16 else 0
    points += 1 if classes >= 3 or n >= 20 else 0

    if n < 12:
        feedback.append("Use at least 12 characters; length matters more than symbols.")
    if classes < 3 and n < 20:
        feedback.append("Mix lowercase, uppercase, digits and symbols, or use a longer passphrase.")
    if _has_sequence(password):
        points -= 1
        feedback.append("Avoid sequences like 'abcd', '1234' or keyboard rows like 'qwer'.")
    if re.fullmatch(r"[A-Za-z]+\d{1,4}[!.?]?", password):
        points -= 1
        feedback.append("A word followed by a number (like 'Summer2026') is one of the first patterns attackers try.")
    if _has_repeat(password):
        points -= 1
        feedback.append("Avoid repeated characters like 'aaa'.")

    return Strength(max(0, min(4, points)), feedback)
