"""
strength_analyzer.py - Password strength analysis engine.

Evaluates password strength using entropy calculation, character class
analysis, pattern detection, and dictionary word checking.
"""

import math
import re
from common_passwords import is_common_password


def _charset_size(password: str) -> int:
    """Estimate the effective character-set size used by the password."""
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        size += 33
    return max(size, 1)


def calculate_entropy(password: str) -> float:
    """Calculate Shannon entropy (bits) for a password.

    Entropy = length * log2(charset_size)
    Higher entropy means a larger search space for brute-force attacks.
    """
    charset = _charset_size(password)
    if len(password) == 0:
        return 0.0
    return len(password) * math.log2(charset)

_KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
]

_LEET_MAP = {
    "@": "a", "4": "a", "8": "b", "(": "c", "3": "e",
    "6": "g", "#": "h", "1": "i", "!": "i", "0": "o",
    "5": "s", "7": "t", "+": "t", "2": "z",
}


def _deleet(password: str) -> str:
    """Reverse common leet-speak substitutions."""
    return "".join(_LEET_MAP.get(ch, ch) for ch in password.lower())


def detect_patterns(password: str) -> list:
    """Detect common weak patterns in a password.

    Returns a list of human-readable pattern descriptions found.
    """
    issues = []

    # Repeated characters (e.g. aaaaaa)
    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains repeated character sequences")

    # Sequential digits (e.g. 123456)
    digits = "0123456789"
    for length in range(4, len(password) + 1):
        for start in range(len(digits) - length + 1):
            seq = digits[start:start + length]
            if seq in password:
                issues.append(f"Contains sequential digits ({seq})")
                break
        else:
            continue
        break
    # Reverse sequential digits
    for length in range(4, len(password) + 1):
        for start in range(len(digits) - length + 1):
            seq = digits[start:start + length][::-1]
            if seq in password:
                issues.append(f"Contains reverse sequential digits ({seq})")
                break
        else:
            continue
        break

    # Keyboard walks (e.g. qwerty, asdf)
    lower = password.lower()
    for row in _KEYBOARD_ROWS:
        for length in range(4, len(row) + 1):
            for start in range(len(row) - length + 1):
                seq = row[start:start + length]
                if seq in lower:
                    issues.append(f"Contains keyboard walk pattern ({seq})")
                    break
            else:
                continue
            break

    # Leet-speak disguised common words
    cleaned = _deleet(password)
    if cleaned != password.lower() and is_common_password(cleaned):
        issues.append("Uses leet-speak substitution of a common password")

    # Date-like patterns
    if re.search(r"(19|20)\d{2}", password):
        issues.append("Contains a year (potential date pattern)")

    # All same case
    alpha_only = re.sub(r"[^a-zA-Z]", "", password)
    if len(alpha_only) >= 4 and (alpha_only == alpha_only.upper() or alpha_only == alpha_only.lower()):
        issues.append("Uses only one letter case")

    return issues

_STRENGTH_LEVELS = [
    (0,  "Very Weak"),
    (28, "Weak"),
    (36, "Fair"),
    (60, "Strong"),
    (80, "Very Strong"),
]


def rate_strength(password: str) -> dict:
    """Produce a full strength report for a single password.

    Returns a dict with keys: password_length, charset_size, entropy_bits,
    patterns, is_common, rating, score, recommendations.
    """
    length = len(password)
    charset = _charset_size(password)
    entropy = calculate_entropy(password)
    patterns = detect_patterns(password)
    common = is_common_password(password)

    # Score (0-100): start from entropy, apply penalties
    score = min(int(entropy), 100)
    if common:
        score = max(score - 40, 0)
    score = max(score - len(patterns) * 8, 0)
    if length < 8:
        score = max(score - 20, 0)

    # Rating
    rating = "Very Weak"
    for threshold, label in _STRENGTH_LEVELS:
        if score >= threshold:
            rating = label

    # Recommendations
    recommendations = []
    if length < 12:
        recommendations.append("Increase length to at least 12 characters")
    if not re.search(r"[A-Z]", password):
        recommendations.append("Add uppercase letters")
    if not re.search(r"[a-z]", password):
        recommendations.append("Add lowercase letters")
    if not re.search(r"[0-9]", password):
        recommendations.append("Add digits")
    if not re.search(r"[^a-zA-Z0-9]", password):
        recommendations.append("Add special characters (!@#%^&*)")
    if common:
        recommendations.append("Avoid commonly used passwords")
    if patterns:
        recommendations.append("Avoid predictable patterns and keyboard walks")
    if length >= 12 and not patterns and not common and score < 80:
        recommendations.append("Use a longer passphrase or mix more character types")

    return {
        "password_length": length,
        "charset_size": charset,
        "entropy_bits": round(entropy, 2),
        "patterns": patterns,
        "is_common": common,
        "rating": rating,
        "score": score,
        "recommendations": recommendations,
    }
