#!/usr/bin/env python3
"""
password_auditor.py - Main entry point for the Password Audit Tool.

A command-line utility for auditing password strength, checking policy
compliance, and verifying passwords against the HaveIBeenPwned breach
database using k-anonymity.

Usage:
    python password_auditor.py                        Interactive mode
    python password_auditor.py -p "MyP@ssw0rd"        Audit a specific password
    python password_auditor.py --batch hashes.txt      Batch audit SHA-1 hashes
    python password_auditor.py --policy nist           Use NIST SP 800-63B policy
    python password_auditor.py --no-hibp               Skip breach check
    python password_auditor.py --report results.txt    Save report to file
"""

import argparse
import getpass
import sys

from strength_analyzer import rate_strength
from policy_checker import (
    check_policy,
    PasswordPolicy,
    NIST_POLICY,
    CORPORATE_POLICY,
    PCI_DSS_POLICY,
)
from hibp_checker import (
    check_password as hibp_check_password,
    check_hash as hibp_check_hash,
)
from report_generator import (
    print_strength_report,
    print_policy_report,
    print_breach_report,
    print_batch_summary,
    save_report,
)


POLICY_MAP = {
    "nist": NIST_POLICY,
    "corporate": CORPORATE_POLICY,
    "pci": PCI_DSS_POLICY,
    "pci-dss": PCI_DSS_POLICY,
}


def build_parser():
    """Build and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="password_auditor",
        description=(
            "Password Audit Tool - Analyze password strength, check policy "
            "compliance, and verify against the HaveIBeenPwned breach database "
            "using k-anonymity."
        ),
    )
    parser.add_argument(
        "-p", "--password",
        help="Password to audit (omit to enter interactively)",
    )
    parser.add_argument(
        "--batch", metavar="FILE",
        help="Path to a file of SHA-1 hashes (one per line) for batch auditing",
    )
    parser.add_argument(
        "--policy",
        choices=["nist", "corporate", "pci", "pci-dss"],
        default="corporate",
        help="Password policy to enforce (default: corporate)",
    )
    parser.add_argument(
        "--no-hibp", action="store_true",
        help="Skip HaveIBeenPwned breach check (offline mode)",
    )
    parser.add_argument(
        "--report", metavar="FILE",
        help="Save audit report to a text file",
    )
    parser.add_argument(
        "--show-password", action="store_true",
        help="Display the password in the report (default: masked)",
    )
    return parser


def audit_password(password, policy, skip_hibp=False):
    """Run a full audit on a single password.

    Args:
        password: The plaintext password to audit.
        policy: The policy to check compliance against.
        skip_hibp: If True, skip the HaveIBeenPwned API check.

    Returns:
        A dict containing strength, policy, and breach results.
    """
    strength = rate_strength(password)
    policy_result = check_policy(password, policy)

    breach = {"breached": False, "count": 0, "error": None, "hash_prefix": "N/A"}
    if not skip_hibp:
        breach = hibp_check_password(password)

    return {"strength": strength, "policy": policy_result, "breach": breach}


def run_single(args):
    """Handle single-password audit mode."""
    if args.password:
        password = args.password
    else:
        print("")
        print("Password Audit Tool")
        print("Enter a password to audit (input is hidden):")
        print("")
        password = getpass.getpass("  Password: ")
        if not password:
            print("No password entered. Exiting.")
            sys.exit(1)

    policy = POLICY_MAP.get(args.policy, CORPORATE_POLICY)
    result = audit_password(password, policy, skip_hibp=args.no_hibp)

    # Attach password for optional display
    result["strength"]["_password"] = password

    print_strength_report(result["strength"], show_password=args.show_password)
    print_policy_report(result["policy"])
    if not args.no_hibp:
        print_breach_report(result["breach"])
    if args.report:
        save_report(args.report, [result])


def run_batch(args):
    """Handle batch audit mode (file of SHA-1 hashes)."""
    filepath = args.batch
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            lines = [line.strip() for line in fh if line.strip()]
    except FileNotFoundError:
        print(f"Error: File not found - {filepath}")
        sys.exit(1)
    except IOError as exc:
        print(f"Error reading file: {exc}")
        sys.exit(1)

    if not lines:
        print("No hashes found in the file.")
        sys.exit(1)

    print(f"\nBatch auditing {len(lines)} hash(es)...\n")

    results = []
    for idx, sha1_hash in enumerate(lines, 1):
        print(f"  [{idx}/{len(lines)}] Checking hash {sha1_hash[:10]}...")
        breach = hibp_check_hash(sha1_hash)

        # In batch mode we only have hashes, so strength/policy checks are limited
        result = {
            "strength": {
                "password_length": "N/A (hash only)",
                "entropy_bits": "N/A",
                "score": "N/A",
                "rating": "N/A",
                "is_common": False,
                "patterns": [],
                "recommendations": [],
            },
            "policy": {
                "compliant": True,
                "violations": [],
                "policy_name": "N/A (hash only)",
                "checks": {},
            },
            "breach": breach,
        }
        results.append(result)

        if breach["error"]:
            print(f"    Error: {breach['error']}")
        elif breach["breached"]:
            print(f"    BREACHED - found in {breach['count']:,} records")
        else:
            print("    Not found in breach database")

    print_batch_summary(results)

    if args.report:
        save_report(args.report, results)


def main():
    """Main entry point."""
    parser = build_parser()
    args = parser.parse_args()

    if args.batch:
        run_batch(args)
    else:
        run_single(args)


if __name__ == "__main__":
    main()
