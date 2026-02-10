"""
report_generator.py - Generates human-readable audit reports.

Produces formatted console output and optional text-file reports
summarizing password audit results.
"""

import datetime

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init()
    COLOR = True
except ImportError:
    COLOR = False

    class _Dummy:
        """Fallback when colorama is not installed."""
        def __getattr__(self, _):
            return ""

    Fore = _Dummy()
    Style = _Dummy()


def _color_rating(rating: str) -> str:
    """Return a colorized version of a strength rating."""
    if not COLOR:
        return rating
    colors = {
        "Very Weak": Fore.RED,
        "Weak": Fore.RED,
        "Fair": Fore.YELLOW,
        "Strong": Fore.GREEN,
        "Very Strong": Fore.CYAN,
    }
    return colors.get(rating, "") + rating + Style.RESET_ALL


def _color_bool(value, true_label="PASS", false_label="FAIL"):
    """Return colored PASS/FAIL."""
    if not COLOR:
        return true_label if value else false_label
    if value:
        return Fore.GREEN + true_label + Style.RESET_ALL
    return Fore.RED + false_label + Style.RESET_ALL


def print_strength_report(result, show_password=False):
    """Print a formatted strength analysis to the console."""
    print("")
    print("=" * 60)
    print("  PASSWORD STRENGTH ANALYSIS")
    print("=" * 60)

    if show_password:
        pw = result.get("_password", "***")
        print(f"  Password:        {pw}")

    print(f"  Length:           {result['password_length']} characters")
    print(f"  Charset size:    {result['charset_size']} characters")
    print(f"  Entropy:         {result['entropy_bits']} bits")
    print(f"  Common password: {_color_bool(not result['is_common'], 'No', 'YES - FOUND')}")
    print(f"  Score:           {result['score']} / 100")
    print(f"  Rating:          {_color_rating(result['rating'])}")

    if result["patterns"]:
        print("")
        print("  Detected patterns:")
        for p in result["patterns"]:
            print(f"    - {p}")

    if result["recommendations"]:
        print("")
        print("  Recommendations:")
        for r in result["recommendations"]:
            print(f"    - {r}")

    print("=" * 60)

def print_policy_report(result):
    """Print a formatted policy compliance report to the console."""
    print("")
    print("-" * 60)
    print(f"  POLICY COMPLIANCE: {result['policy_name']}")
    print("-" * 60)
    status = _color_bool(result["compliant"], "COMPLIANT", "NON-COMPLIANT")
    print(f"  Status: {status}")

    print("")
    print("  Rule checks:")
    for rule, passed in result["checks"].items():
        label = rule.replace("_", " ").title()
        print(f"    [{_color_bool(passed)}] {label}")

    if result["violations"]:
        print("")
        print("  Violations:")
        for v in result["violations"]:
            print(f"    - {v}")

    print("-" * 60)


def print_breach_report(result):
    """Print a formatted breach check report to the console."""
    print("")
    print("-" * 60)
    print("  HAVEIBEENPWNED BREACH CHECK")
    print("-" * 60)
    print(f"  Hash prefix sent: {result['hash_prefix']}  (only 5 of 40 chars transmitted)")

    if result["error"]:
        if COLOR:
            print(f"  Status: {Fore.YELLOW}ERROR{Style.RESET_ALL}")
        else:
            print("  Status: ERROR")
        print(f"  Detail: {result['error']}")
    elif result["breached"]:
        if COLOR:
            print(f"  Status: {Fore.RED}BREACHED{Style.RESET_ALL}")
        else:
            print("  Status: BREACHED")
        print(f"  Found in {result['count']:,} breach records")
        print("  Recommendation: Change this password immediately")
    else:
        if COLOR:
            print(f"  Status: {Fore.GREEN}NOT FOUND{Style.RESET_ALL}")
        else:
            print("  Status: NOT FOUND")
        print("  This password was not found in known breach databases")

    print("-" * 60)

def print_batch_summary(results):
    """Print a summary table for batch audit results."""
    total = len(results)
    breached = sum(1 for r in results if r.get("breach", {}).get("breached", False))
    non_compliant = sum(1 for r in results if not r.get("policy", {}).get("compliant", True))
    weak = sum(1 for r in results if isinstance(r.get("strength", {}).get("score", 0), int) and r["strength"]["score"] < 36)

    print("")
    print("=" * 60)
    print("  BATCH AUDIT SUMMARY")
    print("=" * 60)
    print(f"  Total passwords audited:  {total}")
    print(f"  Breached (HIBP):          {breached}")
    print(f"  Policy violations:        {non_compliant}")
    print(f"  Weak or very weak:        {weak}")
    print("=" * 60)

    if breached > 0 or non_compliant > 0 or weak > 0:
        print("")
        print("  [!] Action required - see individual results above for details.")
    else:
        print("")
        print("  All passwords passed audit checks.")
    print("")


def save_report(filepath, results):
    """Save a plain-text audit report to a file."""
    lines = []
    lines.append("PASSWORD AUDIT REPORT")
    lines.append(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 60)
    lines.append("")

    for idx, r in enumerate(results, 1):
        strength = r.get("strength", {})
        policy = r.get("policy", {})
        breach = r.get("breach", {})

        lines.append(f"--- Password #{idx} ---")
        lines.append(f"  Length:      {strength.get('password_length', 'N/A')}")
        lines.append(f"  Entropy:     {strength.get('entropy_bits', 'N/A')} bits")
        lines.append(f"  Score:       {strength.get('score', 'N/A')} / 100")
        lines.append(f"  Rating:      {strength.get('rating', 'N/A')}")
        lines.append(f"  Common:      {'Yes' if strength.get('is_common') else 'No'}")
        lines.append(f"  Compliant:   {'Yes' if policy.get('compliant') else 'No'}")
        lines.append(f"  Breached:    {'Yes' if breach.get('breached') else 'No'}")

        if breach.get("breached"):
            lines.append(f"  Breach count: {breach.get('count', 0):,}")

        if strength.get("patterns"):
            lines.append("  Patterns:")
            for p in strength["patterns"]:
                lines.append(f"    - {p}")

        if policy.get("violations"):
            lines.append("  Violations:")
            for v in policy["violations"]:
                lines.append(f"    - {v}")

        if strength.get("recommendations"):
            lines.append("  Recommendations:")
            for rec in strength["recommendations"]:
                lines.append(f"    - {rec}")

        lines.append("")

    # Summary
    total = len(results)
    breached = sum(1 for r in results if r.get("breach", {}).get("breached", False))
    non_compliant = sum(1 for r in results if not r.get("policy", {}).get("compliant", True))
    weak = sum(1 for r in results if isinstance(r.get("strength", {}).get("score", 0), int) and r["strength"]["score"] < 36)

    lines.append("=" * 60)
    lines.append("SUMMARY")
    lines.append(f"  Total audited:     {total}")
    lines.append(f"  Breached:          {breached}")
    lines.append(f"  Policy violations: {non_compliant}")
    lines.append(f"  Weak passwords:    {weak}")
    lines.append("=" * 60)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"\nReport saved to: {filepath}")
