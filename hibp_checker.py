"""
hibp_checker.py - HaveIBeenPwned breach database integration using k-anonymity.

This module checks whether a password has appeared in known data breaches
by querying the HaveIBeenPwned Passwords API. It uses a k-anonymity model
so that the full password (or its full hash) is NEVER transmitted over the
network.

How k-anonymity works here:
    1. The password is hashed with SHA-1 locally.
    2. Only the first 5 characters of the hex digest (the prefix) are sent
       to the API.
    3. The API returns all hash suffixes that match that prefix.
    4. The tool checks locally whether the full hash appears in the returned
       list.

This means the HaveIBeenPwned server never sees the actual password or its
complete hash, preserving user privacy.
"""

import hashlib
import requests

HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
REQUEST_TIMEOUT = 10


def _sha1_hash(password: str) -> str:
    """Return the uppercase hex SHA-1 digest of a password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_password(password: str) -> dict:
    """Check a password against the HaveIBeenPwned breach database.

    Uses k-anonymity: only the first 5 hex characters of the SHA-1 hash
    are sent to the API. The full hash never leaves the local machine.

    Args:
        password: The plaintext password to check.

    Returns:
        A dict with keys: breached, count, error, hash_prefix.
    """
    full_hash = _sha1_hash(password)
    prefix = full_hash[:5]
    suffix = full_hash[5:]

    try:
        response = requests.get(
            HIBP_API_URL + prefix,
            headers={"User-Agent": "Password-Audit-Tool"},
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        return {
            "breached": False,
            "count": 0,
            "error": f"API request failed: {exc}",
            "hash_prefix": prefix,
        }

    for line in response.text.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0] == suffix:
            return {
                "breached": True,
                "count": int(parts[1]),
                "error": None,
                "hash_prefix": prefix,
            }

    return {
        "breached": False,
        "count": 0,
        "error": None,
        "hash_prefix": prefix,
    }

def check_hash(sha1_hash: str) -> dict:
    """Check a SHA-1 hash directly against HaveIBeenPwned.

    Useful for batch mode where you already have hashes and do not want
    to handle plaintext passwords.

    Args:
        sha1_hash: A full 40-character SHA-1 hex digest.

    Returns:
        Same dict structure as check_password().
    """
    sha1_hash = sha1_hash.upper().strip()
    if len(sha1_hash) != 40:
        return {
            "breached": False,
            "count": 0,
            "error": "Invalid SHA-1 hash (must be 40 hex characters)",
            "hash_prefix": sha1_hash[:5] if len(sha1_hash) >= 5 else "",
        }

    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    try:
        response = requests.get(
            HIBP_API_URL + prefix,
            headers={"User-Agent": "Password-Audit-Tool"},
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        return {
            "breached": False,
            "count": 0,
            "error": f"API request failed: {exc}",
            "hash_prefix": prefix,
        }

    for line in response.text.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0] == suffix:
            return {
                "breached": True,
                "count": int(parts[1]),
                "error": None,
                "hash_prefix": prefix,
            }

    return {
        "breached": False,
        "count": 0,
        "error": None,
        "hash_prefix": prefix,
    }
