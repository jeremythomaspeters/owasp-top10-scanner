#!/usr/bin/env python3
"""owasp-top10-scanner: a lightweight static scanner for the OWASP Top 10 (2025).

Scans Python and JavaScript/TypeScript source files for common patterns
mapped to the OWASP Top 10 2025 categories (A01-A10). Every finding is a
heuristic, not proof of a vulnerability: confirm each one by reading the
surrounding code before reporting or fixing it.

Usage:
    python scanner.py <path> [--json] [--min-severity high]

Exit code 0 = no findings at or above the minimum severity, 1 = findings.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "0.1.0"

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    category: str  # e.g. "A04"
    title: str
    severity: str  # critical | high | medium | low
    file: str
    line: int
    snippet: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# ---------------------------------------------------------------------------
# Checks: (category, title, severity, regex, recommendation, file filter)
# A check fires when its regex matches a line. Keep patterns narrow so the
# scanner stays useful instead of noisy.
# ---------------------------------------------------------------------------

CHECKS = [
    # A01 — Broken Access Control
    (
        "A01", "Route without an authorization check",
        "medium", re.compile(r"@app\.route\(|@router\.(get|post|put|delete)\("),
        "Verify every route enforces authorization, not just authentication. "
        "Check record ownership on each request (deny by default) and keep the "
        "authorization logic in one place so no route can forget it.",
    ),
    # A02 — Security Misconfiguration
    (
        "A02", "Debug mode enabled",
        "high", re.compile(r"DEBUG\s*=\s*True|debug\s*=\s*True"),
        "Disable debug mode in production. Debug pages leak stack traces, "
        "environment details, and sometimes an interactive console.",
    ),
    (
        "A02", "Wildcard CORS origin",
        "medium", re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|CORS\(.*origins\s*=\s*\[?['\"]\*"),
        "Restrict CORS to the exact origins the app needs instead of '*', "
        "especially when credentials or cookies are involved.",
    ),
    # A03 — Software Supply Chain Failures
    (
        "A03", "Unpinned dependency in requirements file",
        "medium", re.compile(r"^[a-zA-Z0-9_.\-]+\s*(>=|~=|>|$)", re.MULTILINE),
        "Pin exact versions in a lockfile (pip-compile, Poetry, uv) and keep an "
        "SBOM. Unpinned ranges let a malicious or broken release slip in.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (MD5 / SHA1)",
        "high", re.compile(r"hashlib\.(md5|sha1)\s*\(|Crypto\.Hash\.(MD5|SHA1)"),
        "MD5 and SHA1 are broken for security use. Hash passwords with Argon2 "
        "or bcrypt, and use SHA-256 or better for integrity checks.",
    ),
    (
        "A04", "Hardcoded secret or password",
        "critical", re.compile(r"(?i)(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
        "Never hardcode secrets. Load them from a secret manager or environment "
        "variables, and rotate any secret that was ever committed.",
    ),
    (
        "A04", "Plain HTTP URL in code",
        "medium", re.compile(r"['\"]http://[^'\"]+['\"]"),
        "Use HTTPS for all traffic. Plain HTTP exposes data and credentials to "
        "anyone on the network path.",
    ),
    # A05 — Injection
    (
        "A05", "Possible SQL injection via string formatting",
        "high", re.compile(r"execute\s*\(\s*f['\"]|execute\s*\(.*%.*%|execute\s*\(.*\.format\(|f['\"]\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\b"),
        "Use parameterized queries / prepared statements. Never build SQL by "
        "concatenating or formatting user input into the query string.",
    ),
    (
        "A05", "Shell command execution with shell=True",
        "high", re.compile(r"subprocess\.\w+\(.*shell\s*=\s*True|os\.system\s*\("),
        "Avoid shell=True and os.system with user-influenced input. Pass "
        "arguments as a list to subprocess without a shell.",
    ),
    (
        "A05", "Dynamic code execution (eval / exec)",
        "high", re.compile(r"\beval\s*\(|\bexec\s*\("),
        "Never eval() or exec() untrusted input. It runs arbitrary code with "
        "the application's full privileges.",
    ),
    (
        "A05", "Raw HTML injection (innerHTML / dangerouslySetInnerHTML)",
        "medium", re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML"),
        "Encode output instead of injecting raw HTML. innerHTML with user data "
        "is a stored/reflected XSS vector.",
    ),
    # A06 — Insecure Design
    (
        "A06", "Login route without rate limiting",
        "medium", re.compile(r"@app\.route\(['\"][^'\"]*(login|auth|signin)['\"]"),
        "Threat-model authentication flows: rate-limit login attempts, lock "
        "accounts after repeated failures, and test abuse cases (e.g. "
        "unlimited reservations, negative quantities).",
    ),
    # A07 — Authentication Failures
    (
        "A07", "Hardcoded session secret key",
        "high", re.compile(r"SECRET_KEY\s*=\s*['\"][^'\"]+['\"]"),
        "Generate the session secret at deploy time and store it outside the "
        "codebase. A leaked SECRET_KEY lets an attacker forge sessions.",
    ),
    (
        "A07", "Session cookie without security flags",
        "medium", re.compile(r"SESSION_COOKIE_(HTTPONLY|SECURE)\s*=\s*False"),
        "Set session cookies HttpOnly and Secure, with SameSite=Lax or Strict, "
        "so they cannot be stolen over plain HTTP or read by scripts.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (pickle / yaml.load)",
        "high", re.compile(r"pickle\.loads?\s*\(|yaml\.load\s*\("),
        "Never deserialize untrusted data with pickle or yaml.load (use "
        "yaml.safe_load). Verify digital signatures on updates and artifacts.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Authentication failure handled without logging",
        "low", re.compile(r"except.*(?:Auth|Login|Permission).*:\s*$"),
        "Log authentication, access-control, and validation failures to a "
        "central, tamper-resistant store with real-time alerts.",
    ),
    # A10 — Mishandling of Exceptional Conditions
    (
        "A10", "Bare except that swallows errors",
        "medium", re.compile(r"^\s*except\s*:\s*$|^\s*except\s+Exception\s*:\s*\n\s*pass"),
        "Fail closed: catch specific exceptions, log them, and deny access on "
        "error. A bare except/pass hides failures and can bypass checks.",
    ),
    (
        "A10", "Fail-open error handler returns success",
        "high", re.compile(r"except.*:\s*\n\s*return\s+(True|200|['\"]ok['\"])"),
        "Design error paths to deny by default. Returning success from an "
        "exception handler can bypass a security check entirely.",
    ),
]

# File types the scanner reads. Requirements files get the A03 check only.
CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx"}
REQUIREMENTS_NAMES = {"requirements.txt", "requirements-dev.txt"}


def scan_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings
    lines = text.splitlines()
    is_requirements = path.name in REQUIREMENTS_NAMES

    for category, title, severity, pattern, recommendation in CHECKS:
        if is_requirements and category != "A03":
            continue
        if not is_requirements and category == "A03":
            continue
        for lineno, line in enumerate(lines, start=1):
            if line.strip().startswith("#"):
                continue  # comments are documentation, not code
            if not pattern.search(line):
                continue
            if category == "A01":
                # Only flag a route when no authorization marker appears
                # nearby (10 lines below the decorator). A route wrapped in
                # @login_required / an ownership check is the secure pattern.
                window = "\n".join(lines[lineno:lineno + 10])
                if re.search(
                    r"login_required|require_auth|authorize|check_permission|"
                    r"current_user\.is_admin|abort\(403\)",
                    window,
                ):
                    continue
            findings.append(
                Finding(
                    category=category,
                    title=title,
                    severity=severity,
                    file=str(path),
                    line=lineno,
                    snippet=line.strip()[:160],
                    recommendation=recommendation,
                )
            )
    return findings


def is_test_file(path: Path) -> bool:
    """True for test files and files under test directories.

    Test fixtures routinely trip heuristic checks on purpose (fake http://
    URLs, dummy secrets, deliberately vulnerable code), so they are skipped
    by default. Use --include-tests to scan them anyway.
    """
    if path.name == "conftest.py":
        return True
    if any(part in {"tests", "test", "__tests__"} for part in path.parts):
        return True
    stem = path.stem
    return stem.startswith("test_") or stem.endswith("_test") or stem.endswith(".test")


def scan_path(root: Path, include_tests: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
    if root.is_file():
        return scan_file(root)
    for path in sorted(root.rglob("*")):
        if path.is_dir() or any(part in skip_dirs for part in path.parts):
            continue
        if not include_tests and is_test_file(path):
            continue
        if path.suffix in CODE_EXTENSIONS or path.name in REQUIREMENTS_NAMES:
            findings.extend(scan_file(path))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"owasp-top10-scanner {VERSION} — static checks for the OWASP Top 10 (2025)."
    )
    parser.add_argument("path", help="file or directory to scan")
    parser.add_argument("--json", action="store_true", help="emit findings as JSON")
    parser.add_argument(
        "--min-severity", default="low",
        choices=list(SEVERITY_RANK),
        help="only report findings at or above this severity (default: low)",
    )
    parser.add_argument(
        "--include-tests", action="store_true",
        help="also scan test files and test directories (skipped by default)",
    )
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print(f"error: no such file or directory: {root}", file=sys.stderr)
        return 2

    findings = scan_path(root, include_tests=args.include_tests)
    threshold = SEVERITY_RANK[args.min_severity]
    findings = [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line))

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        if not findings:
            print("Summary: No findings. (Heuristics only — a clean scan is not proof of security.)")
        for f in findings:
            print(f"[{f.severity.upper()}] {f.category} — {f.title}")
            print(f"  {f.file}:{f.line}: {f.snippet}")
            print(f"  Fix: {f.recommendation}\n")
        if findings:
            by_category: dict[str, int] = {}
            for f in findings:
                by_category[f.category] = by_category.get(f.category, 0) + 1
            print("Summary:", ", ".join(f"{c}: {n}" for c, n in sorted(by_category.items())))

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
