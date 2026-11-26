#!/usr/bin/env python3
"""Offline password strength auditor: entropy, policy checks, common-password and pattern detection.

Nothing is sent over the network. The password is read with getpass, so it never shows up in shell history.

    python -m tools.password_auditor
"""
from __future__ import annotations

import getpass
import math
import re
import string
import sys
from dataclasses import dataclass, field

COMMON = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "abc123", "111111",
    "1234567", "password1", "123123", "admin", "letmein", "welcome", "monkey", "dragon",
    "iloveyou", "sunshine", "football", "princess", "qwerty123", "000000", "passw0rd", "egypt",
}
KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
LEET = str.maketrans("@4310$5!7", "aaeiosstt")


@dataclass
class Audit:
    score: int
    rating: str
    entropy_bits: float
    issues: list[str] = field(default_factory=list)


def charset_size(pw: str) -> int:
    size = 0
    if any(c in string.ascii_lowercase for c in pw): size += 26
    if any(c in string.ascii_uppercase for c in pw): size += 26
    if any(c in string.digits for c in pw): size += 10
    if any(c in string.punctuation for c in pw): size += len(string.punctuation)
    if any(c not in string.printable for c in pw): size += 100
    return size


def entropy(pw: str) -> float:
    """Upper-bound estimate: length × log2(character pool)."""
    return len(pw) * math.log2(charset_size(pw)) if pw else 0.0


def has_sequence(pw: str, n: int = 4) -> bool:
    low = pw.lower()
    for row in KEYBOARD_ROWS + (string.ascii_lowercase,):
        for i in range(len(row) - n + 1):
            chunk = row[i:i + n]
            if chunk in low or chunk[::-1] in low:
                return True
    return False


def audit(pw: str) -> Audit:
    issues: list[str] = []
    base = pw.lower().translate(LEET)
    if pw.lower() in COMMON or base in COMMON or re.sub(r"\d+$", "", base) in COMMON:
        issues.append("is (a variation of) a very common password")
    if len(pw) < 12:
        issues.append(f"is only {len(pw)} characters (use 12+)")
    if not re.search(r"[A-Z]", pw): issues.append("has no uppercase letter")
    if not re.search(r"[a-z]", pw): issues.append("has no lowercase letter")
    if not re.search(r"\d", pw): issues.append("has no digit")
    if not re.search(r"[^\w\s]", pw): issues.append("has no symbol")
    if re.search(r"(.)\1{2,}", pw): issues.append("repeats the same character 3+ times")
    if has_sequence(pw): issues.append("contains a keyboard or alphabet sequence")
    if re.search(r"(19|20)\d{2}", pw): issues.append("contains what looks like a year")

    bits = entropy(pw)
    score = min(100, int(bits * 1.2)) - 15 * len(issues)
    if any("common" in i for i in issues):
        score = min(score, 5)
    score = max(0, score)
    rating = "very weak" if score < 20 else "weak" if score < 45 else "fair" if score < 70 else "strong"
    return Audit(score, rating, round(bits, 1), issues)


def main() -> int:
    pw = getpass.getpass("Password to audit (hidden): ")
    a = audit(pw)
    print(f"\nScore:   {a.score}/100  ({a.rating})")
    print(f"Entropy: ~{a.entropy_bits} bits")
    if a.issues:
        print("\nThis password:")
        for i in a.issues:
            print(f"  • {i}")
    else:
        print("\nNo issues found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
