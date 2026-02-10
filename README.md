# Password Audit Tool

A Python command-line tool for auditing password strength, checking organizational policy compliance, and verifying passwords against the HaveIBeenPwned breach database using k-anonymity. Designed for security professionals, IT administrators, and anyone who wants to evaluate password security without compromising privacy.

## Features

- **Strength Analysis** - Calculates Shannon entropy, detects keyboard walk patterns, sequential digits, repeated characters, leet-speak substitutions, and date patterns
- **Policy Compliance** - Validates passwords against configurable policies including NIST SP 800-63B, Corporate Standard, and PCI-DSS v4.0
- **Breach Detection** - Checks passwords against the HaveIBeenPwned database of over 600 million compromised passwords using k-anonymity
- **Batch Audit Mode** - Audit multiple SHA-1 password hashes from a file in a single run
- **Built-in Common Password List** - Includes the top 1,000 most commonly used passwords for instant dictionary checking
- **Report Generation** - Produces detailed reports with actionable recommendations, exportable to text files
- **Color-Coded Output** - Terminal output uses color coding for quick visual assessment

## How K-Anonymity Works

This tool never sends your full password or its complete hash over the network. Here is how the privacy-preserving k-anonymity model works:

1. Your password is hashed locally using SHA-1
2. Only the **first 5 characters** of the 40-character hex hash are sent to the HaveIBeenPwned API
3. The API returns all hash suffixes matching that prefix (typically 500-800 results)
4. The tool compares the full hash **locally** against the returned suffixes

The server never sees your password, and it cannot determine which of the returned hashes (if any) belongs to you. This approach was designed by Troy Hunt and Cloudflare specifically to enable safe breach checking.

## Installation

```bash
git clone https://github.com/seanibeziako/password-audit-tool.git
cd password-audit-tool
pip install -r requirements.txt
```

## Usage

### Interactive Mode

Run the tool without arguments to enter a password securely (input is hidden):

```bash
python password_auditor.py
```

### Audit a Specific Password

```bash
python password_auditor.py -p "MyP@ssw0rd123"
```

### Choose a Policy

```bash
# NIST SP 800-63B (focuses on length and breach checking, no complexity rules)
python password_auditor.py -p "MyPassword" --policy nist

# Corporate Standard (12+ chars, all character classes required)
python password_auditor.py -p "MyPassword" --policy corporate

# PCI-DSS v4.0
python password_auditor.py -p "MyPassword" --policy pci-dss
```

### Offline Mode (Skip Breach Check)

```bash
python password_auditor.py -p "TestPassword" --no-hibp
```

### Batch Audit (SHA-1 Hashes)

Create a file with one SHA-1 hash per line, then:

```bash
python password_auditor.py --batch hashes.txt
```

### Save Report to File

```bash
python password_auditor.py -p "MyP@ssw0rd" --report audit_results.txt
```

## Sample Output

```
============================================================
  PASSWORD STRENGTH ANALYSIS
============================================================
  Length:           11 characters
  Charset size:    95 characters
  Entropy:         72.27 bits
  Common password: No
  Score:           72 / 100
  Rating:          Strong

  Recommendations:
    - Increase length to at least 12 characters
============================================================

------------------------------------------------------------
  POLICY COMPLIANCE: Corporate Standard
------------------------------------------------------------
  Status: NON-COMPLIANT

  Rule checks:
    [FAIL] Min Length
    [PASS] Uppercase
    [PASS] Lowercase
    [PASS] Digit
    [PASS] Special
    [PASS] Consecutive Chars
    [PASS] Not Common
    [PASS] No Banned Words

  Violations:
    - Password length (11) is below minimum (12)
------------------------------------------------------------

------------------------------------------------------------
  HAVEIBEENPWNED BREACH CHECK
------------------------------------------------------------
  Hash prefix sent: A94A8  (only 5 of 40 chars transmitted)
  Status: BREACHED
  Found in 3,861,493 breach records
  Recommendation: Change this password immediately
------------------------------------------------------------
```

## Privacy and Security

- **Your password never leaves your machine in plaintext.** All hashing is performed locally before any network communication.
- **Only a 5-character hash prefix is transmitted** to the HaveIBeenPwned API. This is not enough information to reconstruct or identify your password.
- **No passwords are stored or logged** by this tool. If you use interactive mode, input is hidden from the terminal.
- **Batch mode operates on hashes only.** You can audit password hashes without ever handling the original plaintext.

## Available Policies

| Policy | Min Length | Uppercase | Lowercase | Digit | Special | Common Check |
|--------|-----------|-----------|-----------|-------|---------|-------------|
| NIST SP 800-63B | 8 | No | No | No | No | Yes |
| Corporate Standard | 12 | Yes | Yes | Yes | Yes | Yes |
| PCI-DSS v4.0 | 12 | Yes | Yes | Yes | Yes | Yes |

## Project Structure

```
password-audit-tool/
    password_auditor.py      Main CLI entry point
    strength_analyzer.py     Entropy calculation and pattern detection
    policy_checker.py        Configurable policy compliance engine
    hibp_checker.py          HaveIBeenPwned API integration (k-anonymity)
    report_generator.py      Console and file report formatting
    common_passwords.py      Built-in list of 1,000 common passwords
    requirements.txt         Python dependencies
    README.md                Project documentation
```

## Technologies Used

- **Python 3.10+** - Core language
- **requests** - HTTP client for HaveIBeenPwned API calls
- **hashlib** - SHA-1 hashing (standard library)
- **colorama** - Cross-platform colored terminal output
- **dataclasses** - Clean policy configuration objects
- **argparse** - CLI argument parsing (standard library)

## About the Author

Sean Ibeziako is a cybersecurity student with a 3.8 GPA, pursuing CompTIA A+ and Security+ certifications. With hands-on IT support experience and a focus on security operations, Sean is building practical tools that demonstrate real-world cybersecurity skills. This project reflects core competencies in password security, API integration, privacy-preserving techniques, and Python development - skills directly applicable to SOC analyst and security engineering roles.

- GitHub: [github.com/seanibeziako](https://github.com/seanibeziako)
