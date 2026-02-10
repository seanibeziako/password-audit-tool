"""
policy_checker.py - Configurable password policy compliance checker.

Define organizational password policies (minimum length, required character
classes, etc.) and validate passwords against them.
"""

import re
from dataclasses import dataclass, field
from common_passwords import is_common_password


@dataclass
class PasswordPolicy:
    """Represents an organizational password policy.

    Attributes:
        name: Human-readable policy name.
        min_length: Minimum acceptable password length.
        require_uppercase: Require at least one uppercase letter.
        require_lowercase: Require at least one lowercase letter.
        require_digit: Require at least one digit.
        require_special: Require at least one special character.
        max_consecutive_chars: Max identical consecutive chars (0 = no limit).
        reject_common: Reject passwords in the common password list.
        custom_banned_words: Additional words not allowed in the password.
    """
    name: str = "Default Policy"
    min_length: int = 8
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_digit: bool = True
    require_special: bool = True
    max_consecutive_chars: int = 3
    reject_common: bool = True
    custom_banned_words: list = field(default_factory=list)


# Pre-built policies for common standards

NIST_POLICY = PasswordPolicy(
    name="NIST SP 800-63B",
    min_length=8,
    require_uppercase=False,
    require_lowercase=False,
    require_digit=False,
    require_special=False,
    max_consecutive_chars=0,
    reject_common=True,
)

CORPORATE_POLICY = PasswordPolicy(
    name="Corporate Standard",
    min_length=12,
    require_uppercase=True,
    require_lowercase=True,
    require_digit=True,
    require_special=True,
    max_consecutive_chars=3,
    reject_common=True,
)

PCI_DSS_POLICY = PasswordPolicy(
    name="PCI-DSS v4.0",
    min_length=12,
    require_uppercase=True,
    require_lowercase=True,
    require_digit=True,
    require_special=True,
    max_consecutive_chars=0,
    reject_common=True,
)

def check_policy(password: str, policy=None) -> dict:
    """Check a password against a policy and return a compliance report.

    Args:
        password: The plaintext password to evaluate.
        policy: The policy to check against. Defaults to CORPORATE_POLICY.

    Returns:
        A dict with keys: policy_name, compliant, violations, checks.
    """
    if policy is None:
        policy = CORPORATE_POLICY

    violations = []
    checks = {}

    # Length
    length_ok = len(password) >= policy.min_length
    checks["min_length"] = length_ok
    if not length_ok:
        violations.append(
            f"Password length ({len(password)}) is below minimum ({policy.min_length})"
        )

    # Uppercase
    if policy.require_uppercase:
        has_upper = bool(re.search(r"[A-Z]", password))
        checks["uppercase"] = has_upper
        if not has_upper:
            violations.append("Missing required uppercase letter")
    else:
        checks["uppercase"] = True

    # Lowercase
    if policy.require_lowercase:
        has_lower = bool(re.search(r"[a-z]", password))
        checks["lowercase"] = has_lower
        if not has_lower:
            violations.append("Missing required lowercase letter")
    else:
        checks["lowercase"] = True

    # Digit
    if policy.require_digit:
        has_digit = bool(re.search(r"[0-9]", password))
        checks["digit"] = has_digit
        if not has_digit:
            violations.append("Missing required digit")
    else:
        checks["digit"] = True

    # Special character
    if policy.require_special:
        has_special = bool(re.search(r"[^a-zA-Z0-9]", password))
        checks["special"] = has_special
        if not has_special:
            violations.append("Missing required special character")
    else:
        checks["special"] = True

    # Consecutive characters
    if policy.max_consecutive_chars > 0:
        pat = r"(.)\1{" + str(policy.max_consecutive_chars) + r",}"
        no_repeats = not bool(re.search(pat, password))
        checks["consecutive_chars"] = no_repeats
        if not no_repeats:
            violations.append(
                f"Contains more than {policy.max_consecutive_chars} identical consecutive characters"
            )
    else:
        checks["consecutive_chars"] = True

    # Common password check
    if policy.reject_common:
        not_common = not is_common_password(password)
        checks["not_common"] = not_common
        if not not_common:
            violations.append("Password appears in the common password list")
    else:
        checks["not_common"] = True

    # Custom banned words
    if policy.custom_banned_words:
        lower_pw = password.lower()
        found_banned = [w for w in policy.custom_banned_words if w.lower() in lower_pw]
        no_banned = len(found_banned) == 0
        checks["no_banned_words"] = no_banned
        if not no_banned:
            violations.append(
                "Contains banned word(s): " + ", ".join(found_banned)
            )
    else:
        checks["no_banned_words"] = True

    return {
        "policy_name": policy.name,
        "compliant": len(violations) == 0,
        "violations": violations,
        "checks": checks,
    }
