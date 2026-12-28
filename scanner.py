#!/usr/bin/env python3
"""owasp-top10-scanner: a lightweight static scanner for the OWASP Top 10 (2025).

Scans Python, JavaScript/TypeScript, HTML, CSS, PHP, JSON, Ruby, Go, Java,
Kotlin, Rust, C, C++, Objective-C, C#, Scala, and Swift files for common patterns
mapped to the OWASP Top 10 2025 categories (A01-A10). Every finding is a
heuristic, not proof of a vulnerability: confirm each one by reading the
surrounding code before reporting or fixing it.

Usage:
    python scanner.py <path> [--json] [--sarif] [--min-severity high] [--ai-triage]

Exit code 0 = no findings at or above the minimum severity, 1 = findings.

A finding whose match is only mentioned in a string literal (documentation,
an error message, a check definition) is still reported, but marked
[POSSIBLE FALSE POSITIVE] with confidence "uncertain" — the scanner flags
it and says so, rather than hiding it. --ai-triage asks Gemini (your own key:
GEMINI_API_KEY, or asked for interactively) to judge each finding; see
triage_findings.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import date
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
    # "likely" normally; "uncertain" when the match is only mentioned in a
    # string literal (or looks like a code pattern, not a real URL). The
    # finding is still reported either way — a label is not a removal.
    confidence: str = "likely"
    note: str = ""  # why this finding is uncertain; empty when likely
    ai_verdict: str = ""  # true_positive | false_positive | uncertain
    ai_reasoning: str = ""  # one line from the AI triage pass

    def to_dict(self) -> dict:
        data = asdict(self)
        # "confidence" is always reported. The note and the AI verdict
        # fields only appear when they carry something.
        if not data["note"]:
            del data["note"]
        if not data["ai_verdict"]:
            del data["ai_verdict"]
            del data["ai_reasoning"]
        return data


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
        "medium", re.compile(r"['\"]http://(?!www\.w3\.org/|apache\.org/xml/features/|xml\.org/sax/features/)[^'\"]+['\"]"),
        "Use HTTPS for all traffic. Plain HTTP exposes data and credentials to "
        "anyone on the network path. (w3.org namespace identifiers like "
        "xmlns=\"http://www.w3.org/2000/svg\" and XML parser feature names "
        "like \"http://apache.org/xml/features/disallow-doctype-decl\" are "
        "skipped — they are names, not addresses, and are never fetched.)",
    ),
    # A05 — Injection
    (
        "A05", "Possible SQL injection via string formatting",
        "high", re.compile(
            r"(?:execute|executemany|executescript)\s*\(\s*f['\"]"
            r"|(?:execute|executemany|executescript)\s*\([^)]*['\"]\s*%"
            r"|(?:execute|executemany|executescript)\s*\(.*\.format\("
            r"|(?:execute|executemany|executescript)\s*\([^)]*\+\s*(?!['\"])\w"
            r"|f['\"]\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\b"
        ),
        "Use parameterized queries / prepared statements. Never build SQL by "
        "concatenating or formatting user input into the query string.",
    ),
    (
        "A05", "Raw SQL built with formatting (Django .raw / .extra)",
        "high", re.compile(
            r"\.(?:raw|extra)\s*\(\s*f['\"]"
            r"|\.(?:raw|extra)\s*\([^)]*['\"]\s*%"
            r"|\.(?:raw|extra)\s*\(.*\.format\("
            r"|\.(?:raw|extra)\s*\([^)]*\+\s*(?!['\"])\w"
        ),
        "Use parameterized raw queries: pass values as %s placeholders with a "
        "params list, never formatted into the SQL string.",
    ),
    (
        "A05", "SQLAlchemy text() built with formatting",
        "high", re.compile(
            r"\btext\s*\(\s*f['\"]"
            r"|\btext\s*\([^)]*['\"]\s*%"
            r"|\btext\s*\(.*\.format\("
            r"|\btext\s*\([^)]*\+\s*(?!['\"])\w"
        ),
        "Use :name placeholders in text() and pass values as a params dict to "
        "session.execute(). Formatting values into the SQL defeats the "
        "parameterization.",
    ),
    (
        "A05", "SQL query built with a template literal",
        "high", re.compile(r"\b(?:query|raw|execute)\s*\(\s*`[^`]*\$\{"),
        "Use parameterized queries with placeholders ($1, ?) and a values "
        "array. Interpolating values into a template literal makes the query "
        "injectable.",
    ),
    (
        "A05", "Shell command execution with shell=True",
        "high", re.compile(r"subprocess\.\w+\(.*shell\s*=\s*True|os\.system\s*\("),
        "Avoid shell=True and os.system with user-influenced input. Pass "
        "arguments as a list to subprocess without a shell.",
    ),
    (
        "A05", "Dynamic code execution (eval / exec)",
        "high", re.compile(r"(?<!\.)\beval\s*\(|(?<!\.)\bexec\s*\("),
        "Never eval() or exec() untrusted input. It runs arbitrary code with "
        "the application's full privileges. (RegExp.exec() and other .exec() "
        "methods are skipped, as are exec() method definitions — they run a "
        "pattern match or declare a method, not code.)",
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
# HTML files get the generic checks plus HTML_CHECKS below.
# CSS files get the generic checks plus CSS_CHECKS below.
# JSON files get JSON_CHECKS only (the generic checks would double-report
# their secrets).
# YAML workflow files (.github/workflows/*.yml) and action definitions
# (action.yml) get YAML_CHECKS only — the generic checks are code patterns
# and would misfire on YAML.
# TOML files get TOML_CHECKS only, for the same reason.
# Ruby files get the generic checks plus RUBY_CHECKS below.
# Go files get the generic checks plus GO_CHECKS below.
CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx"}
HTML_EXTENSIONS = {".html", ".htm"}
CSS_EXTENSIONS = {".css"}
PHP_EXTENSIONS = {".php"}
JSON_EXTENSIONS = {".json"}
YAML_EXTENSIONS = {".yml", ".yaml"}
TOML_EXTENSIONS = {".toml"}
RUBY_EXTENSIONS = {".rb", ".rake"}
GO_EXTENSIONS = {".go"}
JAVA_EXTENSIONS = {".java"}
KOTLIN_EXTENSIONS = {".kt", ".kts"}
RUST_EXTENSIONS = {".rs"}
C_EXTENSIONS = {".c", ".h"}
CPP_EXTENSIONS = {".cpp", ".cc", ".cxx", ".hpp"}
OBJC_EXTENSIONS = {".m", ".mm"}
CSHARP_EXTENSIONS = {".cs"}
SCALA_EXTENSIONS = {".scala"}
SWIFT_EXTENSIONS = {".swift"}
REQUIREMENTS_NAMES = {"requirements.txt", "requirements-dev.txt"}

# CSS-only checks: same tuple shape as CHECKS, run only on .css.
# The generic A04 plain-HTTP check already covers quoted http:// URLs in
# CSS (e.g. url("http://...")), so the check below only covers the
# unquoted form.
CSS_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Plain HTTP resource in CSS",
        "medium", re.compile(r"(?i)url\(\s*http://"),
        "Load fonts, images, and imports over HTTPS. A plain-HTTP resource "
        "on an HTTPS page is mixed content: it can be intercepted or swapped.",
    ),
    # A05 — Injection (CSS exfiltration / executable CSS)
    (
        "A05", "Value attribute selector (CSS exfiltration)",
        "medium", re.compile(r"\[value\^="),
        "Attribute selectors on input values let injected CSS read a field "
        "character by character (each prefix match triggers a different "
        "background URL). Never allow untrusted CSS with value selectors.",
    ),
    (
        "A05", "Executable CSS (expression / behavior / javascript:)",
        "medium", re.compile(r"(?i)expression\s*\(|-moz-binding|behavior\s*:|url\(\s*['\"]?\s*javascript:"),
        "CSS must never execute code. expression() and behavior: are legacy IE "
        "vectors and javascript: URLs run script — remove them.",
    ),
]

# HTML-only checks: same tuple shape as CHECKS, run only on .html/.htm.
# The generic A04 plain-HTTP check already covers mixed content
# (<script src="http://...">), so it is not duplicated here.
HTML_CHECKS = [
    # A05 — Injection (XSS)
    (
        "A05", "Inline event handler attribute",
        "medium", re.compile(r"(?i)\son(click|dblclick|mouseover|mouseout|mousedown|mouseup|keydown|keyup|keypress|submit|load|error|focus|blur|change|input)\s*="),
        "Move the handler into a script with addEventListener and encode any "
        "user data before inserting it. Inline handlers mix code with markup "
        "and are a classic XSS vector.",
    ),
    (
        "A05", "javascript: URL in link",
        "medium", re.compile(r"(?i)href\s*=\s*['\"]\s*javascript:"),
        "Never use javascript: URLs — they execute code in the page's context. "
        "Use a button with a click handler, or a plain link to a real URL.",
    ),
    (
        "A05", "iframe without sandbox attribute",
        "medium", re.compile(r"<iframe(?![^>]*\bsandbox\b)"),
        "Add a sandbox attribute (e.g. sandbox=\"allow-scripts\") so framed "
        "content cannot navigate the top page, run plugins, or submit forms "
        "beyond what you allow.",
    ),
    (
        "A05", "target=_blank without rel=noopener",
        "low", re.compile(r"<a[^>]*target\s*=\s*['\"]_blank['\"](?![^>]*noopener)"),
        "Add rel=\"noopener\" (or noreferrer) so the opened page cannot reach "
        "back with window.opener and rewrite the original tab (tabnabbing).",
    ),
    # A07 — Authentication Failures
    (
        "A07", "Password input with autocomplete enabled",
        "low", re.compile(r"<input[^>]*type\s*=\s*['\"]password['\"](?![^>]*autocomplete\s*=\s*['\"](off|new-password)['\"])"),
        "Set autocomplete=\"new-password\" (or off) on password fields so the "
        "browser does not store credentials where other scripts can read them.",
    ),
]

# PHP-only checks: same tuple shape as CHECKS, run only on .php.
# The generic checks also run on PHP files (hardcoded secrets, plain HTTP,
# eval), so those are not duplicated here.
PHP_CHECKS = [
    # A05 — Injection
    (
        "A05", "SQL query built with an interpolated variable",
        "high", re.compile(r"(mysqli_query|mysql_query)\s*\([^,]+,[^)]*\$\w+|->query\s*\([^)]*\$\w+"),
        "Use prepared statements with bound parameters (PDO or mysqli "
        "prepare/bind). Building SQL with variables lets an attacker inject "
        "their own SQL.",
    ),
    (
        "A05", "Prepared statement built with an interpolated variable",
        "high", re.compile(r"->prepare\s*\([^)]*\$\w+"),
        "Prepare the query with ? or :name placeholders and bind values with "
        "bindParam() or execute([...]). Interpolating into prepare() defeats "
        "the point of preparing it.",
    ),
    (
        "A05", "Unescaped user input echoed to page (reflected XSS)",
        "high", re.compile(r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)"),
        "Escape output with htmlspecialchars($input, ENT_QUOTES, 'UTF-8') "
        "before echoing it. Raw user input in the page is a reflected XSS "
        "vector.",
    ),
    (
        "A05", "Shell command execution",
        "high", re.compile(r"\b(system|shell_exec|passthru|popen|proc_open|create_function)\s*\("),
        "Never pass user input to shell functions. If a command must run, "
        "validate against an allow-list and use escapeshellarg() on every "
        "argument.",
    ),
    # A01 — Broken Access Control
    (
        "A01", "File inclusion with user input (LFI / RFI)",
        "high", re.compile(r"\b(include|include_once|require|require_once)\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)"),
        "Never include a file named by user input. Map input to an allow-list "
        "of known files instead.",
    ),
    (
        "A01", "extract() on user input overwrites variables",
        "medium", re.compile(r"\bextract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"),
        "extract() lets request data overwrite your variables, including "
        "security flags. Read named keys out of $_GET/$_POST explicitly.",
    ),
    (
        "A01", "Open redirect via user input",
        "medium", re.compile(r"header\s*\([^)]*Location[^)]*\$_(GET|POST|REQUEST)"),
        "Validate redirect targets against an allow-list of local paths. "
        "An attacker-controlled Location header turns your site into a "
        "phishing redirect.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unserializing user input (PHP object injection)",
        "high", re.compile(r"\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"),
        "Never unserialize() user input — it can instantiate arbitrary "
        "classes. Use json_decode() instead.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (MD5 / SHA1)",
        "high", re.compile(r"\b(md5|sha1)\s*\("),
        "MD5 and SHA1 are broken for security use. Hash passwords with "
        "password_hash() (Argon2 or bcrypt), and use hash('sha256', ...) "
        "for integrity checks.",
    ),
]

# JSON-only checks: same tuple shape as CHECKS, run only on .json.
# The plain-HTTP check is repeated here because JSON files skip the
# generic CHECKS (they would double-report secrets).
JSON_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Hardcoded secret in JSON",
        "high", re.compile(r'"(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|client[_-]?secret)"\s*:\s*"([^"]{4,})"'),
        "Never commit secrets. Move them to environment variables or a secret "
        "manager, and rotate any secret that was ever committed.",
    ),
    (
        "A04", "Bearer token in JSON",
        "high", re.compile(r"Bearer\s+([A-Za-z0-9\-_\.]{10,})"),
        "Bearer tokens are credentials. Move them to environment variables or "
        "a secret manager, and rotate any token that was ever committed.",
    ),
    (
        "A04", "Plain HTTP URL in JSON",
        "medium", re.compile(r"http://[^\s\"']+"),
        "Use HTTPS for all URLs. Plain HTTP exposes data and credentials to "
        "anyone on the network path.",
    ),
]

# YAML-only checks: same tuple shape as CHECKS, run only on workflow files
# (.github/workflows/*.yml) and action definitions (action.yml). The
# pull_request_target check runs on workflows only — actions have no
# triggers. A `# zizmor: ignore[dangerous-triggers]` comment marks a
# trigger as reviewed.
YAML_CHECKS = [
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Dangerous pull_request_target trigger",
        "high", re.compile(r"(^\s*on\s*:.*\bpull_request_target\b|^\s*['\"]?pull_request_target['\"]?\s*:|^\s*-\s*['\"]?pull_request_target['\"]?\b)"),
        "pull_request_target runs with write access and repo secrets, and "
        "checks out the PR's code by default — a malicious PR can steal "
        "secrets or push code. Prefer pull_request, or if you must use it, "
        "never check out the PR head and pin every action by SHA.",
    ),
    (
        "A08", "Unpinned GitHub Action",
        "medium", re.compile(r"""uses:\s*['"]?[\w.-]+/[\w.-]+(?:/[^@\s'"]*)?@(?![0-9a-f]{40}(?:[\s'"#]|$))"""),
        "Pin actions to a full commit SHA, e.g. uses: actions/checkout@"
        "11bd71901bbe5b1630ceea73d27597364c9af683. A tag or branch can be "
        "moved to different code; a SHA cannot.",
    ),
    (
        "A08", "PyPI publish uses a long-lived API token",
        "medium", re.compile(r"(password\s*:\s*['\"]?\$\{\{\s*secrets\.[A-Za-z0-9_]*PYPI[A-Za-z0-9_]*|(?:twine\s+upload|uv\s+publish)\b[^\n]*\$\{\{\s*secrets\.\w+)"),
        "Publish with trusted publishing (OIDC) instead: pypa/gh-action-pypi-publish "
        "needs no password when the workflow has id-token: write permission, and it "
        "attests the release by default. A stored API token can be stolen and reused.",
    ),
    (
        "A08", "npm publish uses a long-lived token",
        "medium", re.compile(r"(?:NODE_AUTH_TOKEN|NPM_TOKEN)\s*:\s*['\"]?\$\{\{\s*secrets\.(?:NPM_TOKEN|NODE_AUTH_TOKEN)[A-Za-z0-9_]*"),
        "Publish with npm trusted publishing (OIDC) instead: it mints a short-lived "
        "token in CI and adds provenance. A stored NPM_TOKEN can be stolen and reused.",
    ),
]

# Python versions and the day CPython stops shipping security fixes for
# them (from peps.python.org — the same table the security-inventory's
# supported-Python topic uses). A package that still allows one of these
# installs on a runtime with no security fixes.
PYTHON_END_OF_LIFE = {
    "3.8": "2024-10-07",
    "3.9": "2025-10-31",
    "3.10": "2026-10-01",
    "3.11": "2027-10-01",
    "3.12": "2028-10-01",
    "3.13": "2029-10-01",
    "3.14": "2030-10-01",
}


def oldest_allowed_python(specifier: str) -> str | None:
    """The oldest Python minor (e.g. "3.9") a requires-python specifier
    allows, or None if it cannot be read. Only the common operators are
    understood (>=, >, <=, <, ==, !=, ~=); anything else returns None
    rather than guessing.
    """
    clauses = [c.strip() for c in specifier.split(",") if c.strip()]
    if not clauses:
        return None
    parsed = []
    for clause in clauses:
        match = re.match(r"(>=|<=|==|!=|~=|>|<|===?)\s*(\d+(?:\.\d+)*)(\.\*)?$", clause)
        if not match:
            return None
        op, version, star = match.groups()
        try:
            numbers = tuple(int(p) for p in version.split("."))
        except ValueError:
            return None
        parsed.append((op, numbers, bool(star)))
    for minor in range(8, 17):
        for patch in range(50):
            candidate = (3, minor, patch)
            if all(_specifier_clause_allows(op, numbers, star, candidate) for op, numbers, star in parsed):
                return f"3.{minor}"
    return None


def _specifier_clause_allows(op: str, version: tuple[int, ...], star: bool, candidate: tuple[int, int, int]) -> bool:
    """Whether one requires-python clause (e.g. ">=3.9", "==3.9.*", "~=3.11")
    allows a concrete (major, minor, patch) version. PEP 440 rules, for the
    operators oldest_allowed_python understands.
    """
    def pad(numbers: tuple[int, ...], length: int) -> tuple[int, ...]:
        return numbers + (0,) * (length - len(numbers))

    if star:
        # "3.9.*": prefix match on the version's components.
        if op == "==":
            return candidate[: len(version)] == version
        if op == "!=":
            return candidate[: len(version)] != version
        return False
    if op == "~=":
        # "~=3.9" means ">=3.9, ==3.*"; "~=3.9.2" means ">=3.9.2, ==3.9.*".
        return pad(candidate, 3) >= pad(version, 3) and candidate[: len(version) - 1] == version[:-1]
    if op in ("==", "==="):
        return pad(candidate, 3) == pad(version, 3)
    if op == "!=":
        return pad(candidate, 3) != pad(version, 3)
    if op == ">=":
        return pad(candidate, 3) >= pad(version, 3)
    if op == ">":
        return pad(candidate, 3) > pad(version, 3)
    if op == "<=":
        return pad(candidate, 3) <= pad(version, 3)
    if op == "<":
        return pad(candidate, 3) < pad(version, 3)
    return False


# Ruby-only checks: same tuple shape as CHECKS, run only on .rb / .rake.
# The generic CHECKS also run on Ruby files (eval(), hardcoded secrets,
# plain http:// URLs), so these cover only what the generic patterns miss:
# ActiveRecord interpolation, Ruby shell/eval forms, Rails helpers, and
# Ruby's own crypto/serialization APIs.
RUBY_CHECKS = [
    # A05 — Injection
    (
        "A05", "SQL query built with string interpolation",
        "high", re.compile(r"\b(?:where|order|find_by_sql|select|group|having|joins|from|pluck|delete_all|update_all|execute)\s*\(\s*\"[^\"]*#\{"),
        "Use parameterized queries: where(\"name = ?\", name) or named "
        "placeholders (where(\"name = :name\", name: name)). Interpolating "
        "into the SQL string makes the query injectable.",
    ),
    (
        "A05", "Shell command built with string interpolation",
        "high", re.compile(r"`[^`]*#\{|%x[\[\{\(][^\]\}\)]*#\{|\b(?:system|exec|spawn)\s*\(\s*\"[^\"]*#\{"),
        "Never build a shell command from interpolated input. Pass arguments "
        "as a list (system(\"ls\", dir)) or validate against an allow-list "
        "first — a backtick, %x, system, exec, or spawn call with #{...} in "
        "it runs whatever the input contains.",
    ),
    (
        "A05", "Dynamic code evaluation with interpolation",
        "high", re.compile(r"\b(?:instance_eval|class_eval|module_eval)\s*\(?\s*\"[^\"]*#\{"),
        "Never eval() untrusted input — instance_eval / class_eval / "
        "module_eval run arbitrary code with the application's full "
        "privileges. (Plain eval() is already flagged by the generic check.)",
    ),
    (
        "A05", "Unescaped output marked as safe HTML",
        "medium", re.compile(r"\.html_safe\b|\braw\s*\("),
        "html_safe and raw() turn off Rails' escaping. Only use them on "
        "strings the application built itself — never on user input, or it "
        "is a stored XSS vector. Prefer the default escaped output.",
    ),
    (
        "A05", "Method invoked by name from user input (send)",
        "high", re.compile(r"(?:\.(?:send|public_send)|(?<!\.)\bsend)\s*\(\s*(?:params|request\.)"),
        "Calling send() with a user-controlled method name lets an attacker "
        "invoke any method on the object. Map the input to an allow-list of "
        "method names instead.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (Digest::MD5 / Digest::SHA1)",
        "high", re.compile(r"\bDigest::(?:MD5|SHA1)\b"),
        "MD5 and SHA1 are broken for security use. Hash passwords with "
        "bcrypt (has_secure_password), and use Digest::SHA256 or better for "
        "integrity checks.",
    ),
    (
        "A04", "Block cipher in ECB mode",
        "medium", re.compile(r"Cipher[^)]*\bECB\b", re.IGNORECASE),
        "ECB mode leaks patterns in the plaintext — identical blocks encrypt "
        "identically. Use CBC or GCM with a random IV instead.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (YAML.load / Marshal.load)",
        "high", re.compile(r"\bYAML\.load\s*\(|\bMarshal\.(?:load|restore)\s*\("),
        "Never deserialize untrusted data with YAML.load or Marshal.load — "
        "they can instantiate arbitrary classes. Use YAML.safe_load (with "
        "permitted_classes) or JSON instead.",
    ),
    # A01 — Broken Access Control
    (
        "A01", "CSRF protection skipped",
        "high", re.compile(r"skip_before_action\s*:verify_authenticity_token|\bskip_forgery_protection\b"),
        "Skipping verify_authenticity_token leaves the controller open to "
        "cross-site request forgery. If an endpoint genuinely cannot use "
        "tokens (e.g. an API), protect it another way — do not leave it open.",
    ),
    (
        "A01", "Authentication skipped for controller actions",
        "high", re.compile(r"skip_before_action\s*:authenticate_\w+!"),
        "Skipping authentication makes the action public. Only skip it for "
        "actions that are genuinely public, and keep the skip list as small "
        "as possible.",
    ),
    # A02 — Security Misconfiguration
    (
        "A02", "SSL not enforced (force_ssl = false)",
        "medium", re.compile(r"\bforce_ssl\s*=\s*false\b"),
        "Set config.force_ssl = true in production so cookies and "
        "credentials are never sent over plain HTTP.",
    ),
    (
        "A02", "Host authorization disabled (hosts.clear)",
        "medium", re.compile(r"\.hosts\.clear\b"),
        "config.hosts.clear turns off Rails' DNS-rebinding protection. "
        "List the hosts the app should answer for instead.",
    ),
]

# Go-only checks: same tuple shape as CHECKS, run only on .go.
# The generic CHECKS also run on Go files (hardcoded secrets with = or :,
# plain http:// URLs, eval()/exec()), so these cover only what the
# generic patterns miss or what Go spells differently: crypto/md5 and
# friends are imports, := declarations don't match the generic secret
# pattern, and Go's http/sql/exec APIs have their own shapes.
# Two checks are file/window-level and live in scan_file, not here:
# a session cookie literal without HttpOnly/Secure, and an http.Server
# literal without ReadTimeout/WriteTimeout.
GO_CHECKS = [
    # A02 — Security Misconfiguration
    (
        "A02", "TLS verification disabled (InsecureSkipVerify)",
        "high", re.compile(r"InsecureSkipVerify\s*:\s*true"),
        "Never set InsecureSkipVerify in production — it disables "
        "certificate verification and lets anyone on the network "
        "impersonate the server (MITM). Pin the CA or use the system "
        "roots instead.",
    ),
    (
        "A02", "Weak TLS version allowed (TLS 1.0/1.1 or SSL 3.0)",
        "medium", re.compile(r"(?:MinVersion|MaxVersion)\s*:\s*tls\.Version(?:TLS1[01]|SSL30)\b"),
        "TLS 1.0/1.1 and SSL 3.0 are broken. Require TLS 1.2 or better "
        "(MinVersion: tls.VersionTLS12).",
    ),
    (
        "A02", "HTTP server without timeouts (ListenAndServe / Serve)",
        "medium", re.compile(r"\bhttp\.(?:ListenAndServe|Serve)\s*\("),
        "ListenAndServe and Serve use no timeouts — a slow client can "
        "hold connections open forever (Slowloris). Use &http.Server{ "
        "ReadTimeout, WriteTimeout } instead.",
    ),
    (
        "A02", "Wildcard CORS origin",
        "medium", re.compile(r'Access-Control-Allow-Origin"\s*,\s*"\*"|AllowedOrigins\s*[:\(]\s*\[\]string\s*\{\s*"\*"\s*\}|cors\.AllowAll\s*\(\s*\)'),
        "Restrict CORS to the exact origins the app needs instead of '*', "
        "especially when credentials or cookies are involved.",
    ),
    (
        "A02", "Debug/pprof endpoint enabled",
        "medium", re.compile(r'"net/http/pprof"|"/debug/'),
        "net/http/pprof exposes runtime internals (goroutines, heap, "
        "profiles). Do not import it in production builds — gate it "
        "behind a build tag or a debug-only flag.",
    ),
    # A05 — Injection
    (
        "A05", "SQL query built with fmt.Sprintf",
        "high", re.compile(r'\bfmt\.Sprintf\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE|DROP|WITH)\b'),
        "Use parameterized queries (? or $1 placeholders) with db.Query / "
        "db.Exec args. Formatting values into the SQL string makes it "
        "injectable.",
    ),
    (
        "A05", "SQL query built with string concatenation",
        "high", re.compile(r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext)\s*\([^)]*\+"),
        "Use parameterized queries (? or $1 placeholders) with db.Query / "
        "db.Exec args. Concatenating values into the SQL string makes it "
        "injectable.",
    ),
    (
        "A05", "Shell command built with interpolation or shell -c",
        "high", re.compile(r'\bexec\.Command\s*\([^)]*(?:fmt\.Sprintf|\+)|\bexec\.Command\s*\(\s*"(?:sh|bash|zsh)"\s*,\s*"-c"'),
        "Never build a command line from input. Pass arguments as separate "
        "exec.Command args, and never invoke a shell with -c on "
        "user-influenced input.",
    ),
    (
        "A05", "HTML rendered with text/template",
        "medium", re.compile(r'"text/template"'),
        "text/template does not escape HTML — output built with it is an "
        "XSS vector. Use html/template for anything rendered as HTML, and "
        "keep text/template for plain-text output only.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash or cipher (crypto/md5, sha1, des, rc4)",
        "high", re.compile(r'"crypto/(?:md5|sha1|des|rc4)"'),
        "MD5, SHA1, DES, and RC4 are broken for security use. Hash "
        "passwords with bcrypt or Argon2 (golang.org/x/crypto), use "
        "SHA-256 or better for integrity checks, and AES-GCM for "
        "encryption.",
    ),
    (
        "A04", "Insecure random values from math/rand",
        "high", re.compile(
            r"(?:\brand\.(?:Intn|IntN|Int|Int31|Int63|Int64N|Uint32|Uint64|Uint64N|Float64|Read|Shuffle|Perm)\s*\([^)]*(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|apikey|api[_-]?key|private[_-]?key)"
            r"|(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|apikey|api[_-]?key|private[_-]?key).*\brand\.(?:Intn|IntN|Int|Int31|Int63|Int64N|Uint32|Uint64|Uint64N|Float64|Read|Shuffle|Perm)\s*\()",
            re.IGNORECASE,
        ),
        "math/rand is predictable — never use it for tokens, secrets, "
        "passwords, sessions, or keys. Use crypto/rand instead. (A file "
        "that imports crypto/rand is skipped: its rand.* calls are the "
        "secure ones.)",
    ),
    (
        "A04", "JWT signed with alg none",
        "high", re.compile(r"\bSigningMethodNone\b"),
        "A token with alg none carries no signature — anyone can forge it. "
        "Sign with a strong algorithm (HS256 with a long random key, or "
        "RS256/ES256) and verify the algorithm on parse.",
    ),
    (
        "A04", "JWT HMAC signed with a hardcoded key",
        "medium", re.compile(r'SignedString\s*\(\s*\[\]byte\s*\(\s*"[^"]+"\s*\)\s*\)'),
        "A hardcoded signing key in the source means anyone who reads the "
        "code can forge tokens. Load the key from a secret manager or "
        "environment variable, and rotate it if it was ever committed.",
    ),
    (
        "A04", "Hardcoded secret or password (Go := / map form)",
        "critical", re.compile(
            r"(?:\b\w*(?:password|secret|api[_-]?key|token)\w*\s*:=\s*\"[^\"]{4,}\""
            r"|\"(?:password|secret|api[_-]?key|token)\"\s*:\s*\"[^\"]{4,}\")",
            re.IGNORECASE,
        ),
        "Never hardcode secrets. Load them from a secret manager or "
        "environment variables, and rotate any secret that was ever "
        "committed. (The generic check covers = and : forms; this one "
        "covers Go's := declarations and map literals.)",
    ),
    # A07 — Authentication Failures
    (
        "A07", "Weak bcrypt cost (MinCost or cost below 10)",
        "medium", re.compile(r"\bbcrypt\.MinCost\b|\bGenerateFromPassword\s*\([^,]+,\s*[0-9]\s*[,)]"),
        "A bcrypt cost below 10 is too cheap to slow offline guessing. "
        "Use bcrypt.DefaultCost (10) or higher, and never MinCost outside "
        "tests.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (gob decoder)",
        "high", re.compile(r"\bgob\.NewDecoder\s*\("),
        "Never decode gob from untrusted input — gob can instantiate "
        "registered types. Use encoding/json (or a signed, versioned "
        "format) for data you did not create, and verify signatures on "
        "updates and artifacts.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to a log call",
        "low", re.compile(
            r"\b(?:log|slog)\.(?:Print\w*|Debug\w*|Info\w*|Warn\w*|Error\w*|Fatal\w*|WithField\w*)\s*\((?:[^)]*,\s*\"?\w*(?:password|passwd|secret|api[_-]?key|token|auth|bearer|credit[_-]?card|ssn|private[_-]?key)|\s*\w*(?:password|passwd|secret|api[_-]?key|token|auth|bearer|credit[_-]?card|ssn|private[_-]?key))",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
    # A10 — Mishandling of Exceptional Conditions (SSRF)
    (
        "A10", "Possible SSRF: HTTP request with a non-literal URL",
        "high", re.compile(r"(?:\bhttp\.(?:Get|Post|Head|PostForm)|\b\w*[Cc]lient\.(?:Get|Post|Head))\s*\(\s*[a-zA-Z_]"),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services (metadata endpoints, localhost admin "
        "pages) — server-side request forgery.",
    ),
    (
        "A10", "Possible SSRF: http.NewRequest with a variable URL",
        "high", re.compile(r'\bNewRequest\s*\(\s*"[^"]*"\s*,\s*(?:[a-zA-Z_][a-zA-Z0-9_]*|fmt\.Sprintf\s*\()\s*[,)]'),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services — server-side request forgery.",
    ),
]

# Java-only checks: same tuple shape as CHECKS, run on .java and .kt.
# The generic CHECKS also run on Java/Kotlin files (hardcoded secrets with
# = or :, plain http:// URLs), so these cover only what the generic
# patterns miss or what Java/Kotlin spell differently: MessageDigest and
# Cipher are API calls, not imports; secrets also appear in map literals;
# and JDBC/JPA, Runtime.exec, and the XML parsers have their own shapes.
# Three checks are file/window-level and live in scan_file, not here:
# an XML parser factory without disallow-doctype-decl (XXE), an empty
# checkServerTrusted (trust-all TrustManager), and a servlet Cookie
# literal without setHttpOnly/setSecure.
JAVA_CHECKS = [
    # A02 — Security Misconfiguration
    (
        "A02", "Weak TLS/SSL protocol (SSLv3, TLS 1.0/1.1)",
        "high", re.compile(r'SSLContext\s*\.\s*getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)"\s*\)'),
        "SSLv3, TLS 1.0, and TLS 1.1 are broken. Require TLS 1.2 or better "
        "(SSLContext.getInstance(\"TLSv1.3\") or \"TLS\"), and let the runtime "
        "negotiate the highest version both sides support.",
    ),
    (
        "A02", "Hostname verification disabled",
        "high", re.compile(r"new\s+NoopHostnameVerifier\s*\(|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(.*->\s*true"),
        "Never disable hostname verification — it lets anyone on the network "
        "impersonate the server (MITM) even with a valid certificate chain. "
        "Use the default verifier, or pin the expected hostname.",
    ),
    # A05 — Injection
    (
        "A05", "SQL query built with String.format",
        "high", re.compile(r'String\s*\.\s*format\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE|DROP|WITH)\b', re.IGNORECASE),
        "Use parameterized queries (PreparedStatement with ? placeholders, or "
        "a named-parameter template). Formatting values into the SQL string "
        "makes it injectable.",
    ),
    (
        "A05", "SQL query built with string concatenation (JDBC)",
        "high", re.compile(r"\b(?:executeQuery|executeUpdate|execute|executeLargeUpdate)\s*\([^)]*(?:\"[^\"]*\"\s*\+|\+\s*\"[^\"]*\")"),
        "Use PreparedStatement with ? placeholders and setString()/setInt() "
        "for values. Concatenating values into the SQL string makes the "
        "query injectable.",
    ),
    (
        "A05", "SQL query built with string concatenation (JPA)",
        "high", re.compile(r"\b(?:createQuery|createNativeQuery)\s*\([^)]*(?:\"[^\"]*\"\s*\+|\+\s*\"[^\"]*\")"),
        "Use a typed query with named or positional parameters "
        "(:name / ?1) and setParameter(). Concatenating values into the "
        "query string makes it injectable.",
    ),
    (
        "A05", "Shell command built with concatenation or a shell -c",
        "high", re.compile(
            r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\([^)]*(?:\+|String\s*\.\s*format\s*\()"
            r"|Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\([^)]*\"(?:sh|bash|zsh)\"\s*,\s*\"-c\""
            r"|new\s+ProcessBuilder\s*\([^)]*\+"
        ),
        "Never build a command line from input. Pass arguments as separate "
        "ProcessBuilder args (or exec(String[])), and never invoke a shell "
        "with -c on user-influenced input.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (MD5 / SHA-1)",
        "high", re.compile(
            r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)'
            r"|DigestUtils\s*\.\s*(?:getMd5Digest|getSha1Digest|md5Hex|sha1Hex)\s*\("
            r"|Hashing\s*\.\s*(?:md5|sha1)\s*\("
        ),
        "MD5 and SHA-1 are broken for security use. Hash passwords with "
        "bcrypt, Argon2, or PBKDF2, and use SHA-256 or better for integrity "
        "checks. (Computing an MD5/SHA-1 checksum of file contents for an "
        "SBOM or an S3 ETag is an integrity use — note it as acceptable by "
        "design, not a vulnerability.)",
    ),
    (
        "A04", "Weak cipher (DES / RC4 / ECB mode)",
        "high", re.compile(r'Cipher\s*\.\s*getInstance\s*\(\s*"[^"]*(?:\bDES\b|\bRC4\b|/ECB/)'),
        "DES and RC4 are broken, and ECB mode leaks patterns in the "
        "plaintext — identical blocks encrypt identically. Use AES-GCM "
        "with a random IV instead.",
    ),
    (
        "A04", "Insecure random values (java.util.Random / Math.random)",
        "high", re.compile(
            r"(?:\b(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|api[_-]?key|private[_-]?key)[^\n]*\b(?:new\s+(?:java\.util\.)?Random\s*\(|Math\s*\.\s*random\s*\(\)|Random\s*\(\s*\d+\s*\))"
            r"|\b(?:new\s+(?:java\.util\.)?Random\s*\(|Math\s*\.\s*random\s*\(\)|Random\s*\(\s*\d+\s*\))[^\n]*(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|api[_-]?key|private[_-]?key))",
            re.IGNORECASE,
        ),
        "java.util.Random and Math.random are predictable — never use them "
        "for tokens, secrets, passwords, sessions, or keys. Use "
        "java.security.SecureRandom instead. (A seeded Random(42) is "
        "deterministic by construction, so it is flagged too.)",
    ),
    (
        "A04", "JWT signed with alg none",
        "high", re.compile(r"Algorithm\s*\.\s*none\s*\(\)|setHeaderParam\s*\(\s*\"alg\"\s*,\s*\"none\"\s*\)"),
        "A token with alg none carries no signature — anyone can forge it. "
        "Sign with a strong algorithm (HS256 with a long random key, or "
        "RS256/ES256) and verify the algorithm on parse.",
    ),
    (
        "A04", "JWT signed with a hardcoded key",
        "medium", re.compile(r'(?:setSigningKey|signWith|Algorithm\s*\.\s*HMAC(?:256|384|512))\s*\([^)]*"[^"]{4,}"'),
        "A hardcoded signing key in the source means anyone who reads the "
        "code can forge tokens. Load the key from a secret manager or "
        "environment variable, and rotate it if it was ever committed.",
    ),
    (
        "A04", "Hardcoded secret or password (map / put form)",
        "critical", re.compile(r'"(?:password|secret|api[_-]?key|token)"\s*(?:,|\bto\b)\s*"[^"]{4,}"', re.IGNORECASE),
        "Never hardcode secrets. Load them from a secret manager or "
        "environment variables, and rotate any secret that was ever "
        "committed. (The generic check covers = and : forms; this one "
        "covers map.put(\"password\", \"...\") and Kotlin's "
        "mapOf(\"token\" to \"...\").)",
    ),
    # A07 — Authentication Failures
    (
        "A07", "Weak bcrypt cost (below 10)",
        "medium", re.compile(r"BCryptPasswordEncoder\s*\(\s*[0-9]\s*\)|BCrypt\s*\.\s*gensalt\s*\(\s*[0-9]\s*\)"),
        "A bcrypt cost below 10 is too cheap to slow offline guessing. "
        "Use the default cost (10) or higher — BCryptPasswordEncoder() "
        "with no argument, or BCrypt.gensalt() with no argument.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (ObjectInputStream / XMLDecoder / XStream)",
        "high", re.compile(r"(?:new\s+)?ObjectInputStream\s*\(|(?:new\s+)?XMLDecoder\s*\(|\bfromXML\s*\("),
        "Never deserialize untrusted data with ObjectInputStream, XMLDecoder, "
        "or XStream.fromXML — they can instantiate arbitrary classes. Use "
        "JSON (Jackson/Gson) or a signed, versioned format for data you did "
        "not create.",
    ),
    (
        "A08", "Unsafe deserialization config (Jackson default typing / SnakeYAML load)",
        "high", re.compile(r"enableDefaultTyping\s*\(|activateDefaultTyping\s*\(|(?:new\s+)?Yaml\s*\(\s*\)\s*\.\s*load\s*\("),
        "Jackson default typing lets a JSON payload name any class to "
        "instantiate, and SnakeYAML's Yaml().load() does the same for YAML. "
        "Use explicit types (readValue(json, MyClass.class)) or "
        "Yaml().safeLoad() / a SafeConstructor instead.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to a log call",
        "low", re.compile(
            r"(?:\b(?:log|logger|LOGGER|LOG)\s*\.\s*(?:info|debug|warn|error|trace)\s*\([^)]*(?:[,+]\s*\w*(?:password|passwd|secret|api[_-]?key|token|auth|bearer|credit[_-]?card|ssn|private[_-]?key)\b)"
            r"|System\s*\.\s*out\s*\.\s*print(?:ln)?\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token)\b)",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
    # A10 — Mishandling of Exceptional Conditions (SSRF)
    (
        "A10", "Possible SSRF: URL opened with a non-literal URL",
        "high", re.compile(r"(?:new\s+)?URL\s*\(\s*[\$a-zA-Z_][\w.$]*\s*\)\s*\.\s*(?:openConnection|openStream|readText)\s*\("),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services (metadata endpoints, localhost admin "
        "pages) — server-side request forgery.",
    ),
    (
        "A10", "Possible SSRF: HTTP client with a non-literal URL",
        "high", re.compile(
            r"(?:new\s+Http(?:Get|Post|Put|Delete|Head|Patch)\s*\(\s*[a-zA-Z_$]"
            r"|(?:restTemplate|RestTemplate)\s*\.\s*(?:getForObject|getForEntity|postForObject|postForEntity|exchange)\s*\(\s*[a-zA-Z_$]"
            r"|URI\s*\.\s*create\s*\(\s*[a-zA-Z_$])"
        ),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services — server-side request forgery.",
    ),
]

# Kotlin-only checks: same tuple shape as CHECKS, run only on .kt / .kts.
# The JAVA_CHECKS above also run on Kotlin files (the JVM APIs are called
# identically), so these cover only what Kotlin spells differently:
# string templates ("...$name" / "...${name}") inside SQL and shell calls.
KOTLIN_CHECKS = [
    # A05 — Injection
    (
        "A05", "SQL query built with a Kotlin string template",
        "high", re.compile(r'\b(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|query)\s*\(\s*"[^"]*\$(?:\{)?[a-zA-Z_]'),
        "Use parameterized queries (PreparedStatement with ? placeholders, "
        "or a named-parameter template). Interpolating values into the SQL "
        "string with $name / ${name} makes it injectable.",
    ),
    (
        "A05", "Shell command built with a Kotlin string template",
        "high", re.compile(r'Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*"[^"]*\$(?:\{)?[a-zA-Z_]|ProcessBuilder\s*\([^)]*"[^"]*\$(?:\{)?[a-zA-Z_]'),
        "Never build a command line from input. Pass arguments as separate "
        "ProcessBuilder args, and never interpolate a value into a shell "
        "command string.",
    ),
]

# Rust-only checks: same tuple shape as CHECKS, run only on .rs.
# The generic CHECKS also run on Rust files (hardcoded secrets with =,
# plain http:// URLs), so these cover only what the generic patterns miss
# or what Rust spells differently: format!-built queries, Command, unsafe,
# and the md-5/sha1 crate APIs.
# Note on categories: injection is A05 in the OWASP Top 10 2025. The Go/Java
# lists used to label it A03 (a leftover from the 2021 numbering); those
# labels were fixed to A05 on 2026-12-25, and the new languages use A05.
RUST_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (Md5 / Sha1 crates)",
        "high", re.compile(r"\b(?:Md5|Sha1)::(?:new|digest)\s*\("),
        "MD5 and SHA-1 are broken for security use. Hash passwords with "
        "Argon2 or bcrypt, and use Sha256 or better for integrity checks.",
    ),
    (
        "A04", "Hardcoded secret (const / static / typed let)",
        "critical", re.compile(
            r"(?i)\b(?:const|static|let)\s+\w*(?:password|secret|api[_-]?key|token)\w*\s*:\s*[^=;]*=\s*\"[^\"]{4,}\""
        ),
        "Never hardcode secrets. Load them from a secret manager or "
        "environment variables, and rotate any secret that was ever "
        "committed. (The generic check covers untyped let bindings; this "
        "one covers const/static/typed declarations, where the type sits "
        "between the name and the value.)",
    ),
    # A05 — Injection
    (
        "A05", "SQL query built with format!",
        "high", re.compile(r"\bformat!\s*\(\s*\"(?:SELECT|INSERT|UPDATE|DELETE|DROP|WITH)\b[^\"]*\{\s*"),
        "Use parameterized queries (? or $1 placeholders) with sqlx / "
        "rusqlite bind parameters. Formatting values into the SQL string "
        "with format! makes it injectable.",
    ),
    (
        "A05", "Shell command built from input or a shell -c",
        "high", re.compile(
            r"\bCommand::new\s*\(\s*(?:\"(?:sh|bash|zsh)\"|[a-zA-Z_])"
            r"|\.arg\s*\(\s*format!\s*\("
        ),
        "Never build a command line from input. Pass arguments as separate "
        ".arg() values, and never invoke a shell with -c on "
        "user-influenced input. (A literal program name such as "
        "Command::new(\"ls\") is fine — this fires only on a variable "
        "program, a shell, or a format! argument.)",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "unsafe block bypasses memory safety",
        "medium", re.compile(r"\bunsafe\s*\{"),
        "An unsafe block turns off Rust's memory-safety guarantees for "
        "everything inside it — audit it, keep it as small as possible, "
        "and document the invariants the compiler can no longer check.",
    ),
    (
        "A08", "Unsafe deserialization (bincode)",
        "high", re.compile(r"\bbincode::(?:deserialize|deserialize_from)\s*\("),
        "Never deserialize untrusted bytes with bincode — it trusts the "
        "input's shape. Use serde_json (or a signed, versioned format) "
        "for data you did not create.",
    ),
    # A10 — Mishandling of Exceptional Conditions
    (
        "A10", "unwrap() / expect() panics on bad input",
        "low", re.compile(r"\.(?:unwrap|expect)\s*\("),
        "unwrap() and expect() panic — in server or library code a bad "
        "value crashes the process (denial of service). Propagate the "
        "error with ? or handle it instead.",
    ),
    # A02 — Security Misconfiguration
    (
        "A02", "TLS verification disabled (danger_accept_invalid_certs)",
        "high", re.compile(r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)"),
        "Never accept invalid certificates or hostnames in production — "
        "it lets anyone on the network impersonate the server (MITM). "
        "Use the default verifier, or pin the expected CA.",
    ),
    (
        "A10", "Possible SSRF: reqwest request with a non-literal URL",
        "high", re.compile(
            r"\breqwest::(?:get|post)\s*\(\s*[a-zA-Z_]"
            r"|\bClient::new\s*\(\s*\)\s*\.\s*(?:get|post)\s*\(\s*[a-zA-Z_]"
        ),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services — server-side request forgery.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to a log/print call",
        "low", re.compile(
            r"\b(?:println!|eprintln!|log::(?:info|debug|warn|error)!|info!|debug!|warn!|error!)\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token|auth|bearer)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
]

# C-only checks: same tuple shape as CHECKS, run on .c/.h (and on .cpp/
# .cc/.cxx/.hpp and .m/.mm too — C++ and Objective-C are supersets of C,
# so the C checks run on them as well, with CPP_CHECKS / OBJC_CHECKS
# adding what each spells differently). The generic CHECKS also run on
# C files (hardcoded secrets with =, plain http:// URLs), so these cover
# only what the generic patterns miss: the unsafe string functions,
# format-string bugs, system()/popen(), and the OpenSSL APIs. Note the
# generic loop skips lines starting with '#', so the #define secret
# check below lives here, where #define lines are still seen.
C_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (MD5 / SHA1)",
        "high", re.compile(
            r"(?:\b(?:MD5|SHA1)(?:_Init|_Update|_Final)?\s*\(|\bEVP_(?:md5|sha1)\s*\()"
        ),
        "MD5 and SHA-1 are broken for security use. Use EVP_sha256() or "
        "better for integrity checks, and a proper password hash (Argon2 "
        "or bcrypt) for passwords.",
    ),
    (
        "A04", "Weak cipher (DES / RC4)",
        "high", re.compile(r"\b(?:DES_\w+|RC4)\s*\("),
        "DES and RC4 are broken. Use AES-GCM (EVP_aes_256_gcm) with a "
        "random IV instead.",
    ),
    (
        "A04", "Hardcoded secret in a #define",
        "critical", re.compile(
            r"(?i)#\s*define\s+\w*(?:password|secret|api[_-]?key|token)\w*\s+\"[^\"]{4,}\""
        ),
        "Never hardcode secrets. Load them from a secret manager or "
        "environment variables, and rotate any secret that was ever "
        "committed. (The generic check covers = assignments; this one "
        "covers #define, which the generic loop skips.)",
    ),
    (
        "A04", "Insecure random values from rand()",
        "high", re.compile(
            r"(?:\brand\s*\(\s*\)[^\n]*(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|apikey|api[_-]?key|private[_-]?key)"
            r"|(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|apikey|api[_-]?key|private[_-]?key)[^\n]*\brand\s*\(\s*\))",
            re.IGNORECASE,
        ),
        "rand() is predictable — never use it for tokens, secrets, "
        "passwords, sessions, or keys. Use getrandom() or arc4random() "
        "instead.",
    ),
    # A05 — Injection (buffer overflows and format strings are the C
    # form of injection: attacker-controlled input reaching a fixed
    # buffer or a format string)
    (
        "A05", "Unsafe string function (strcpy / strcat / sprintf / gets)",
        "high", re.compile(r"\b(?:strcpy|strcat|sprintf|gets|vsprintf)\s*\("),
        "strcpy, strcat, sprintf, gets, and vsprintf do no bounds "
        "checking — a long input overflows the buffer. Use snprintf, "
        "strncpy (with an explicit terminator), or fgets instead.",
    ),
    (
        "A05", "Format string from a variable (printf / sprintf)",
        "high", re.compile(
            r"\bprintf\s*\(\s*[a-zA-Z_]\w*\s*[,)]"
            r"|\bsprintf\s*\(\s*[^,]+,\s*[a-zA-Z_]\w*\s*[,)]"
            r"|\bfprintf\s*\(\s*(?:stderr|stdout|stdin)\s*,\s*[a-zA-Z_]\w*\s*[,)]"
        ),
        "A format string that comes from a variable lets an attacker "
        "read and write memory (%x / %n). Pass a literal format string "
        "and the value as an argument instead.",
    ),
    (
        "A05", "scanf without a field width (%s)",
        "high", re.compile(r"\bscanf\s*\(\s*\"[^\"]*%s"),
        "scanf(\"%s\") reads without a bound and overflows the buffer. "
        "Give the field a width (\"%63s\" for a 64-byte buffer) or use "
        "fgets instead.",
    ),
    (
        "A05", "Shell command execution with unsanitized input",
        "high", re.compile(
            r"\b(?:system|popen)\s*\(\s*(?![\"'])[a-zA-Z_]"
            r"|\bexec[lv][pe]?\s*\(\s*[a-zA-Z_]"
        ),
        "Never pass a variable to system(), popen(), or the exec family "
        "— it runs whatever the input contains. Validate against an "
        "allow-list, or pass arguments as a list to execv() with a fixed "
        "program path. (A literal command string is fine — this fires "
        "only on a variable first argument.)",
    ),
    # A02 — Security Misconfiguration
    (
        "A02", "World-writable file (chmod 0777)",
        "medium", re.compile(r"\bchmod\s*\([^)]*0?777\b"),
        "chmod 0777 makes the file writable by everyone on the machine. "
        "Use the narrowest mode that works (0600 for secrets, 0644 for "
        "data).",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to syslog",
        "low", re.compile(
            r"\bsyslog\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
    # A10 — Mishandling of Exceptional Conditions
    (
        "A10", "Insecure temporary file (tmpnam / mktemp)",
        "medium", re.compile(r"\b(?:tmpnam|mktemp)\s*\("),
        "tmpnam() and mktemp() produce predictable names an attacker can "
        "claim first (symlink attack). Use mkstemp() instead — it creates "
        "the file atomically with mode 0600.",
    ),
]

# C++-only checks: same tuple shape as CHECKS, run only on .cpp/.cc/
# .cxx/.hpp. C_CHECKS run on C++ files too (the C APIs are all callable
# from C++), so these cover only what C++ spells differently: CryptoPP,
# string-built SQL, Boost/cereal deserialization, and std::cout logging.
CPP_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (CryptoPP MD5 / SHA1)",
        "high", re.compile(r"\bCryptoPP::(?:Weak::)?(?:MD5|SHA1)\b"),
        "MD5 and SHA-1 are broken for security use. Use CryptoPP::SHA256 "
        "or better for integrity checks, and a proper password hash "
        "for passwords.",
    ),
    # A05 — Injection
    (
        "A05", "SQL query built with string concatenation",
        "high", re.compile(
            r"\"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\"]*\"\s*\+|\+\s*\"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b"
        ),
        "Use parameterized queries (prepared statements with ? "
        "placeholders). Concatenating values into the SQL string makes "
        "it injectable.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (Boost / cereal archive)",
        "high", re.compile(r"\b(?:boost::archive::(?:binary|text|xml)_iarchive|cereal::BinaryInputArchive)\b"),
        "Never deserialize untrusted data with a Boost or cereal input "
        "archive — it can instantiate arbitrary types. Use a safe format "
        "(JSON) or verify a signature first.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value written to std::cout",
        "low", re.compile(
            r"\bstd::cout\s*<<[^;]*\b\w*(?:password|passwd|secret|api[_-]?key|token)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
]

# Objective-C-only checks: same tuple shape as CHECKS, run only on .m/.mm.
# C_CHECKS run on Objective-C files too (the C APIs are all callable from
# Objective-C), so these cover only what Cocoa spells differently:
# stringWithFormat-built queries, NSUserDefaults secrets, CommonCrypto,
# NSLog, and NSPredicate format strings. One check is file/window-level
# and lives in scan_file, not here: a URLSession challenge handler that
# accepts any server trust.
OBJC_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Hardcoded secret (NSString literal)",
        "critical", re.compile(
            r"(?i)\b\w*(?:password|secret|api[_-]?key|token)\w*\s*=\s*@\"[^\"]{4,}\""
        ),
        "Never hardcode secrets. Load them from a secret manager, the "
        "Keychain, or environment variables, and rotate any secret that "
        "was ever committed. (The generic check covers plain \"...\" "
        "literals; this one covers @\"...\" NSString literals.)",
    ),
    (
        "A04", "Weak hash algorithm (CommonCrypto CC_MD5 / CC_SHA1)",
        "high", re.compile(r"\bCC_(?:MD5|SHA1)\s*\("),
        "MD5 and SHA-1 are broken for security use. Use CC_SHA256 or "
        "better for integrity checks, and a proper password hash for "
        "passwords.",
    ),
    (
        "A04", "Secret stored in NSUserDefaults, not the Keychain",
        "high", re.compile(
            r"(?i)\bsetObject:\s*\w*(?:password|secret|api[_-]?key|token)\w*\s+forKey:"
        ),
        "NSUserDefaults is stored unencrypted in the app's plist — "
        "anyone with the device backup can read it. Store passwords, "
        "tokens, and keys in the Keychain (SecItemAdd / SecItemCopyMatching) "
        "instead.",
    ),
    # A05 — Injection
    (
        "A05", "SQL query built with stringWithFormat",
        "high", re.compile(r"stringWithFormat\s*:\s*@\"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\"]*%@"),
        "Use parameterized queries (sqlite3_bind_* or FMDB placeholders). "
        "Formatting values into the SQL string with stringWithFormat "
        "makes it injectable.",
    ),
    (
        "A05", "Shell invoked via NSTask",
        "high", re.compile(r"setLaunchPath\s*:\s*@\"(?:/bin/sh|/bin/bash|/bin/zsh)\""),
        "Launching /bin/sh from NSTask runs a shell on whatever arguments "
        "follow. Launch the tool directly with an arguments array instead.",
    ),
    (
        "A05", "Predicate built with a format string (NSPredicate injection)",
        "high", re.compile(r"predicateWithFormat\s*:\s*@\"[^\"]*%@"),
        "A predicate format string with %@ substitutions can be "
        "influenced by input. Use predicateWithSubstitutionVariables: or "
        "bind the values with NSExpression instead.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to NSLog",
        "low", re.compile(
            r"\bNSLog\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token|auth)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months — and NSLog output is visible in device logs. Never log "
        "passwords, secrets, tokens, or credentials.",
    ),
]

# C#-only checks: same tuple shape as CHECKS, run only on .cs.
# The generic CHECKS also run on C# files (hardcoded secrets with =,
# plain http:// URLs, eval()/exec()), so these cover only what the
# generic patterns miss or what C# spells differently: SqlCommand,
# Process.Start, BinaryFormatter, the System.Security.Cryptography
# APIs, XXE, and certificate validation.
CSHARP_CHECKS = [
    # A05 — Injection
    (
        "A05", "SQL query built with concatenation or interpolation",
        "high", re.compile(
            r"new\s+SqlCommand\s*\(\s*\$\""
            r"|new\s+SqlCommand\s*\([^)]*\+"
            r"|\$\s*\"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b"
        ),
        "Use parameterized queries (SqlParameter with @name placeholders). "
        "Concatenating or interpolating values into the SQL string makes "
        "it injectable.",
    ),
    (
        "A05", "Shell command built from input (Process.Start)",
        "high", re.compile(
            r"\bProcess\.Start\s*\(\s*\$\""
            r"|\bProcess\.Start\s*\([^)]*\+"
        ),
        "Never build a command line from input. Pass the program and its "
        "arguments separately (ProcessStartInfo with ArgumentList), and "
        "never interpolate a value into the command string.",
    ),
    (
        "A05", "Response.Write with request input (reflected XSS)",
        "high", re.compile(r"\bResponse\.Write\s*\([^)]*Request\s*\["),
        "Response.Write with request data is a reflected XSS vector. "
        "Encode output (Html.Encode / <%: %>) or use a Razor view instead.",
    ),
    (
        "A05", "Request validation disabled (ValidateInput false)",
        "medium", re.compile(r"ValidateInput\s*\(\s*false\s*\)|ValidateRequest\s*=\s*['\"]false['\"]"),
        "ValidateInput(false) / ValidateRequest=\"false\" turns off "
        "ASP.NET's request validation — unencoded input reaches the page. "
        "Leave validation on and encode output instead.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (BinaryFormatter / SoapFormatter)",
        "high", re.compile(r"\b(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|ObjectStateFormatter)\b"),
        "Never deserialize untrusted data with BinaryFormatter, "
        "SoapFormatter, or NetDataContractSerializer — they can "
        "instantiate arbitrary types. Use System.Text.Json (or a signed, "
        "versioned format) instead.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash or cipher (MD5 / SHA1 / DES / RC2)",
        "high", re.compile(
            r"\b(?:MD5|SHA1)\.Create\s*\(|\b(?:MD5|SHA1|DES|RC2)CryptoServiceProvider\b"
        ),
        "MD5, SHA-1, DES, and RC2 are broken for security use. Hash "
        "passwords with bcrypt or PBKDF2, use SHA-256 or better for "
        "integrity checks, and AES-GCM for encryption.",
    ),
    # A05 — Injection (XXE)
    (
        "A05", "XXE: DTD processing enabled or external resolver",
        "high", re.compile(r"\bDtdProcessing\s*\.\s*Parse\b|\bXmlUrlResolver\b"),
        "DtdProcessing.Parse (and an XmlUrlResolver) lets an "
        "attacker-supplied document read local files or exhaust the "
        "parser (XXE / billion laughs). Use DtdProcessing.Prohibit and "
        "XmlResolver = null instead.",
    ),
    # A02 — Security Misconfiguration
    (
        "A02", "TLS verification disabled (certificate callback)",
        "high", re.compile(
            r"\bDangerousAcceptAnyServerCertificateValidator\b"
            r"|ServerCertificateValidationCallback[^;]*=>\s*true"
        ),
        "Never accept any server certificate in production — it lets "
        "anyone on the network impersonate the server (MITM). Use the "
        "default validation, or pin the expected certificate.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to a log call",
        "low", re.compile(
            r"\b(?:Console\.WriteLine|_logger\.(?:LogInformation|LogDebug|LogWarning|LogError)|logger\.(?:Info|Debug|Warn|Error))\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token|auth|bearer)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
    # A10 — Mishandling of Exceptional Conditions (SSRF)
    (
        "A10", "Possible SSRF: HttpClient request with a non-literal URL",
        "high", re.compile(r"\b(?:GetAsync|GetStringAsync|PostAsync|GetStreamAsync)\s*\(\s*[a-zA-Z_]"),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services — server-side request forgery.",
    ),
]

# Scala-only checks: same tuple shape as CHECKS, run only on .scala.
# JAVA_CHECKS also run on Scala files (the JVM APIs are called
# identically), so these cover only what Scala spells differently:
# string interpolation (s"...") inside SQL and shell calls, scala.util
# .Random, typed val secrets, and the Play WS / Source.fromURL shapes.
SCALA_CHECKS = [
    # A05 — Injection
    (
        "A05", "SQL query built with string interpolation",
        "high", re.compile(r"\b(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|query)\s*\(\s*s\"[^\"]*\$(?:\{)?[a-zA-Z_]"),
        "Use parameterized queries (PreparedStatement with ? placeholders, "
        "or a named-parameter template). Interpolating values into the "
        "SQL string with s\"...$name\" makes it injectable.",
    ),
    (
        "A05", "Shell command built with interpolation or a shell -c",
        "high", re.compile(
            r"\bProcess\s*\(\s*s\"[^\"]*\$(?:\{)?[a-zA-Z_]"
            r"|s\"[^\"]*\$(?:\{)?[a-zA-Z_][^\"]*\"\s*!"
            r"|Seq\s*\(\s*\"(?:sh|bash|zsh)\"\s*,\s*\"-c\""
            r"|Runtime\s*\.\s*getRuntime\s*\.\s*exec\s*\(\s*s\""
        ),
        "Never build a command line from input. Pass arguments as a "
        "Seq to Process (or separate ProcessBuilder args), and never "
        "invoke a shell with -c on user-influenced input.",
    ),
    # A04 — Cryptographic Failures
    (
        "A04", "Insecure random values (scala.util.Random)",
        "high", re.compile(
            r"(?:\b(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|api[_-]?key|private[_-]?key)[^\n]*\bscala\.util\.Random\b"
            r"|\bscala\.util\.Random\b[^\n]*(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|api[_-]?key|private[_-]?key))",
            re.IGNORECASE,
        ),
        "scala.util.Random is predictable — never use it for tokens, "
        "secrets, passwords, sessions, or keys. Use "
        "java.security.SecureRandom instead.",
    ),
    (
        "A04", "Hardcoded secret (typed val)",
        "critical", re.compile(
            r"(?i)\bval\s+\w*(?:password|secret|api[_-]?key|token)\w*\s*:\s*\w+\s*=\s*\"[^\"]{4,}\""
        ),
        "Never hardcode secrets. Load them from a secret manager or "
        "environment variables, and rotate any secret that was ever "
        "committed. (The generic check covers untyped vals; this one "
        "covers typed vals, where the type sits between the name and "
        "the value.)",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to a log call",
        "low", re.compile(
            r"\b(?:logger|Logger)\.(?:info|debug|warn|error)\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token|auth|bearer)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months. Never log passwords, secrets, tokens, or credentials — "
        "log that the event happened, not the value.",
    ),
    # A10 — Mishandling of Exceptional Conditions (SSRF)
    (
        "A10", "Possible SSRF: request with a non-literal URL",
        "high", re.compile(
            r"\bws\.url\s*\(\s*[a-zA-Z_]"
            r"|\bSource\.fromURL\s*\(\s*[a-zA-Z_]"
        ),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services — server-side request forgery.",
    ),
]

# Swift-only checks: same tuple shape as CHECKS, run only on .swift.
# Swift shares Apple's frameworks with Objective-C (URLSession, Keychain,
# UserDefaults, NSLog), so these cover what Swift spells differently:
# string interpolation (\(...)) inside SQL and shell calls, CryptoKit's
# Insecure namespace, typed let/var secrets, and the Swift URLSession
# delegate shape. Two checks are file/window-level and live in scan_file,
# not here: a URLSession challenge handler that trusts any server trust,
# and an NSKeyedUnarchiver opened without requiresSecureCoding.
SWIFT_CHECKS = [
    # A04 — Cryptographic Failures
    (
        "A04", "Weak hash algorithm (CryptoKit Insecure / CommonCrypto)",
        "high", re.compile(r"\bInsecure\.(?:MD5|SHA1)\b|\bCC_(?:MD5|SHA1)\s*\("),
        "MD5 and SHA-1 are broken for security use. Use CryptoKit's SHA256 "
        "(or CC_SHA256) for integrity checks, and a proper password hash "
        "for passwords.",
    ),
    (
        "A04", "Hardcoded secret (typed let / var)",
        "critical", re.compile(
            r"(?i)\b(?:let|var)\s+\w*(?:password|secret|api[_-]?key|token)\w*\s*:\s*\w+\s*=\s*\"[^\"]{4,}\""
        ),
        "Never hardcode secrets. Load them from a secret manager, the "
        "Keychain, or environment variables, and rotate any secret that "
        "was ever committed. (The generic check covers untyped let/var; "
        "this one covers typed declarations, where the type sits between "
        "the name and the value.)",
    ),
    (
        "A04", "Secret stored in UserDefaults, not the Keychain",
        "high", re.compile(
            r"(?i)(?:UserDefaults\.\w+\.set|defaults\.set)\s*\(\s*\w*(?:password|secret|api[_-]?key|token)\w*\s*,"
        ),
        "UserDefaults is stored unencrypted in the app's plist — anyone "
        "with the device backup can read it. Store passwords, tokens, and "
        "keys in the Keychain (SecItemAdd / SecItemCopyMatching) instead.",
    ),
    (
        "A04", "Keychain item accessible without passcode",
        "medium", re.compile(r"\bkSecAttrAccessibleAlways\b"),
        "kSecAttrAccessibleAlways lets the item be read even when the "
        "device is locked and has no passcode. Use "
        "kSecAttrAccessibleWhenUnlocked (or WhenUnlockedThisDeviceOnly) "
        "instead.",
    ),
    (
        "A04", "Insecure random values from rand() / random() / drand48()",
        "high", re.compile(
            r"(?:\b(?:rand|random|drand48)\s*\(\s*\)[^\n]*(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|apikey|api[_-]?key|private[_-]?key)"
            r"|(?:token|secret|password|passwd|session|nonce|otp|csrf|salt|apikey|api[_-]?key|private[_-]?key)[^\n]*\b(?:rand|random|drand48)\s*\(\s*\))",
            re.IGNORECASE,
        ),
        "rand(), random(), and drand48() are predictable — never use them "
        "for tokens, secrets, passwords, sessions, or keys. Use "
        "SecRandomCopyBytes or Swift's Int.random(in:) instead. "
        "(Swift's .random(in:) and arc4random() are backed by a CSPRNG, "
        "so they are not flagged.)",
    ),
    # A05 — Injection
    (
        "A05", "SQL query built with string interpolation",
        "high", re.compile(r"\b(?:execute|executeQuery|query|prepare)\s*\([^)]*\"(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\"]*\\\([a-zA-Z_]"),
        "Use parameterized queries (? placeholders with a bind/arguments "
        "array). Interpolating values into the SQL string with \\(...\\) "
        "makes it injectable.",
    ),
    (
        "A05", "Shell command via Process with a shell launch path",
        "high", re.compile(
            r"\b(?:launchPath|executableURL)\s*=\s*(?:URL\(fileURLWithPath:\s*)?\"(?:/bin/sh|/bin/bash|/bin/zsh)\""
            r"|\.arguments\s*=\s*\[[^\]]*\\\("
        ),
        "Launching /bin/sh from Process runs a shell on whatever arguments "
        "follow, and an interpolated argument is code. Launch the tool "
        "directly (executableURL + an arguments array of fixed strings) "
        "instead.",
    ),
    (
        "A05", "JavaScript evaluated with interpolation (WKWebView)",
        "medium", re.compile(r"\bevaluateJavaScript\s*\(\s*\"[^\"]*\\\("),
        "Interpolating a value into JavaScript evaluated in a WKWebView "
        "is a script-injection vector. Build the script with JSON-encoded "
        "arguments or call a page function with the value as a parameter "
        "instead.",
    ),
    (
        "A05", "Predicate built with a format string (NSPredicate injection)",
        "high", re.compile(r"\bNSPredicate\s*\(\s*format:\s*\"[^\"]*%@"),
        "A predicate format string with %@ substitutions can be "
        "influenced by input. Use predicateWithSubstitutionVariables: "
        "or bind the values with NSExpression instead.",
    ),
    # A08 — Software or Data Integrity Failures
    (
        "A08", "Unsafe deserialization (NSKeyedUnarchiver, deprecated API)",
        "high", re.compile(r"\bNSKeyedUnarchiver\.unarchiveObject\s*\("),
        "unarchiveObject(with:) decodes without secure coding — it can "
        "instantiate arbitrary classes from untrusted data. Use "
        "NSKeyedUnarchiver(forReadingFrom:) with requiresSecureCoding = "
        "true, or unarchivedObject(ofClass:from:), instead.",
    ),
    # A09 — Security Logging and Alerting Failures
    (
        "A09", "Sensitive value passed to print / NSLog / os_log",
        "low", re.compile(
            r"\b(?:print|NSLog|os_log)\s*\([^)]*\b\w*(?:password|passwd|secret|api[_-]?key|token|auth)\b",
            re.IGNORECASE,
        ),
        "Log lines are often shipped to a central store and kept for "
        "months — and NSLog output is visible in device logs. Never log "
        "passwords, secrets, tokens, or credentials — log that the event "
        "happened, not the value.",
    ),
    # A10 — Mishandling of Exceptional Conditions (SSRF)
    (
        "A10", "Possible SSRF: URLSession request with a non-literal URL",
        "high", re.compile(
            r"\b(?:dataTask|downloadTask|uploadTask)\s*\(\s*with\s*:\s*[a-z][a-zA-Z0-9_]*\b"
            r"|\bURL\s*\(\s*string\s*:\s*[a-z][a-zA-Z0-9_]*\b"
        ),
        "Validate the URL against an allow-list of hosts and schemes "
        "before fetching it. A URL built from user input lets an attacker "
        "reach internal services — server-side request forgery.",
    ),
]

# Values that are placeholders, not real secrets — skipped by the JSON loop.
JSON_PLACEHOLDER_VALUES = {"", "test", "testing", "password", "secret", "1234", "12345", "abc123"}
JSON_PLACEHOLDER_MARKERS = ("your_", "example", "changeme", "change_me", "placeholder", "xxx", "dummy", "sample", "<", "todo")


def _string_spans(line: str) -> list[tuple[int, int]]:
    """Spans (start, end) of string literals on one line.

    Handles '...' and "..." with backslash escapes, and triple-quoted
    strings that open and close on the same line. A triple-quoted string
    that opens without closing spans to end of line; its continuation
    lines are scanned normally (under-suppression is the safe direction
    for a security scanner). Backticks are not string delimiters:
    template literals and Go raw strings can contain ${...} code.

    Used only to label findings as possible false positives, never to hide them. An eval
    call inside f-string braces is inside the f-string span, so it is
    marked uncertain too: the scanner cannot tell an interpolated
    expression from plain text without parsing, so it flags the hit and
    marks it a possible false positive.
    """
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch in ("'", '"'):
            quote = ch
            triple = line[i:i + 3] == quote * 3
            start = i
            i += 3 if triple else 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                    continue
                if triple:
                    if line[i:i + 3] == quote * 3:
                        i += 3
                        break
                    i += 1
                elif line[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            spans.append((start, i))
        else:
            i += 1
    return spans


# Title prefixes whose matches are bare code tokens: when the match sits
# inside a string literal it is a mention (documentation, an error
# message, a check definition), not a call. Prefixes, not full titles, so
# this table itself contains none of the trigger tokens (the innerHTML
# title, for example, would otherwise flag itself). Only the generic
# loop calls _finding_confidence, so these prefixes only ever meet the
# generic checks — the per-language "Unsafe deserialization (...)"
# titles are not affected. Value-based checks are deliberately NOT here:
# a hardcoded secret or a URL lives in a string by nature, so the string
# IS the value — being inside one is not suspicious for those.
STRING_MENTION_PREFIXES = (
    "Dynamic code execution",
    "Raw HTML injection",
    "Unsafe deserialization",
)


def _finding_confidence(title: str, line: str, match: re.Match) -> tuple[str, str]:
    """Return (confidence, note) for a finding on this line.

    "likely" unless the match is only mentioned in a string literal, in
    which case "uncertain" with a plain-language note. The finding is
    still reported either way — the scanner flags it and says it is not
    sure, rather than hiding it.
    """
    if title == "Plain HTTP URL in code":
        # A URL is a string value by nature, so being inside a string is
        # not suspicious. A match containing a backslash is a code pattern
        # (e.g. a regex fragment), not a URL.
        if "\\" in match.group(0):
            return (
                "uncertain",
                "the match looks like a code pattern, not a real URL — "
                "read the surrounding code to confirm.",
            )
        return "likely", ""
    if title.startswith(STRING_MENTION_PREFIXES):
        start, end = match.span()
        for span_start, span_end in _string_spans(line):
            if start >= span_start and end <= span_end:
                return (
                    "uncertain",
                    "the match is inside a string literal, so it may be a "
                    "mention rather than real code — read the surrounding "
                    "code to confirm.",
                )
    return "likely", ""


def scan_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings
    lines = text.splitlines()
    is_requirements = path.name in REQUIREMENTS_NAMES
    is_html = path.suffix in HTML_EXTENSIONS
    is_css = path.suffix in CSS_EXTENSIONS
    is_php = path.suffix in PHP_EXTENSIONS
    is_json = path.suffix in JSON_EXTENSIONS
    is_ruby = path.suffix in RUBY_EXTENSIONS
    is_go = path.suffix in GO_EXTENSIONS
    is_java = path.suffix in JAVA_EXTENSIONS
    is_kotlin = path.suffix in KOTLIN_EXTENSIONS
    is_rust = path.suffix in RUST_EXTENSIONS
    is_c = path.suffix in C_EXTENSIONS
    is_cpp = path.suffix in CPP_EXTENSIONS
    is_objc = path.suffix in OBJC_EXTENSIONS
    is_csharp = path.suffix in CSHARP_EXTENSIONS
    is_scala = path.suffix in SCALA_EXTENSIONS
    is_swift = path.suffix in SWIFT_EXTENSIONS
    is_toml = path.suffix in TOML_EXTENSIONS
    is_yaml = path.suffix in YAML_EXTENSIONS
    is_workflow = any(
        a == ".github" and b == "workflows"
        for a, b in zip(path.parts, path.parts[1:])
    )
    is_action = path.name in ("action.yml", "action.yaml")

    # JSON files get JSON_CHECKS only — the generic checks would
    # double-report their secrets.
    for category, title, severity, pattern, recommendation in (CHECKS if not (is_json or is_yaml or is_toml) else []):
        if is_requirements and category != "A03":
            continue
        if not is_requirements and category == "A03":
            continue
        for lineno, line in enumerate(lines, start=1):
            if not is_css and line.strip().startswith("#"):
                continue  # comments are documentation, not code
            if is_go and line.strip().startswith("//"):
                continue  # Go comments are documentation, not code
            if (is_java or is_kotlin or is_rust or is_c or is_cpp or is_objc or is_csharp or is_scala or is_swift) and line.strip().startswith("//"):
                continue  # // comments are documentation, not code
            m = pattern.search(line)
            if not m:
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
            if category == "A05" and title.startswith("Dynamic code execution"):
                # Skip exec() method definitions, e.g. `async exec(): ...` in
                # a Redis client, or `func (s *Server) exec(...) {` in Go. A
                # definition sits at the start of the line (after optional
                # modifiers) and is followed by a return type or a body — a
                # call never is.
                if "eval(" not in line and re.search(
                    r"^\s*(async\s+|public\s+|private\s+|protected\s+|static\s+|override\s+|func\s+(?:\([^)]*\)\s*)?)*exec\s*\([^)]*\)\s*[:{]",
                    line,
                ):
                    continue
            confidence, note = _finding_confidence(title, line, m)
            findings.append(
                Finding(
                    category=category,
                    title=title,
                    severity=severity,
                    file=str(path),
                    line=lineno,
                    snippet=line.strip()[:160],
                    recommendation=recommendation,
                    confidence=confidence,
                    note=note,
                )
            )

    if is_html:
        for category, title, severity, pattern, recommendation in HTML_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if not pattern.search(line):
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
        # A01 — form without a CSRF token. A form spans lines, so this is a
        # file-level check: flag a <form>...</form> block with no csrf
        # token field inside it. Only forms that submit to a server can be
        # forged: a form with no action (or action="#"/javascript:) is
        # handled by JavaScript in the browser and never posts anywhere.
        for form in re.finditer(r"<form\b[^>]*>", text, flags=re.IGNORECASE):
            tag = form.group(0)
            action = re.search(
                r"action\s*=\s*['\"]([^'\"]*)['\"]", tag, flags=re.IGNORECASE
            )
            if action is None or action.group(1).strip() in ("", "#"):
                continue
            if action.group(1).strip().lower().startswith("javascript:"):
                continue
            close = text.find("</form>", form.end())
            block = text[form.start():close if close != -1 else len(text)]
            if re.search(r"csrf", block, flags=re.IGNORECASE):
                continue
            lineno = text.count("\n", 0, form.start()) + 1
            findings.append(
                Finding(
                    category="A01",
                    title="Form without CSRF token",
                    severity="medium",
                    file=str(path),
                    line=lineno,
                    snippet=lines[lineno - 1].strip()[:160],
                    recommendation=(
                        "Add a CSRF token hidden field to the form and validate "
                        "it server-side. Without one, another site can submit "
                        "the form as the logged-in user."
                    ),
                )
            )
    if is_css:
        for category, title, severity, pattern, recommendation in CSS_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if not pattern.search(line):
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
    if is_php:
        for category, title, severity, pattern, recommendation in PHP_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if not pattern.search(line):
                    continue
                if (
                    title.startswith("Unescaped user input")
                    and ("htmlspecialchars" in line or "htmlentities" in line)
                ):
                    continue  # output is escaped — the secure pattern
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
    if is_ruby:
        for category, title, severity, pattern, recommendation in RUBY_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("#"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
    if is_go:
        # A file that imports crypto/rand uses rand.Read for real
        # randomness — the math/rand check below must not fire on it.
        uses_crypto_rand = '"crypto/rand"' in text
        for category, title, severity, pattern, recommendation in GO_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
                    continue
                if title.startswith("Insecure random values") and uses_crypto_rand:
                    continue  # rand.* here is crypto/rand, not math/rand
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
        # A07 — session cookie without HttpOnly/Secure, and A02 —
        # http.Server without timeouts. Both literals span lines, so each
        # is checked with a window below its opening line (the same shape
        # as the A01 route check in the generic loop).
        for lineno, line in enumerate(lines, start=1):
            if line.strip().startswith("//"):
                continue
            if re.search(r"&?http\.Cookie\s*\{", line):
                window = "\n".join(lines[lineno - 1:lineno + 5])
                if "HttpOnly" in window and "Secure" in window:
                    continue
                findings.append(
                    Finding(
                        category="A07",
                        title="Session cookie without HttpOnly or Secure flag",
                        severity="medium",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Set HttpOnly and Secure (and SameSite=Lax or "
                            "Strict) on every session cookie so it cannot be "
                            "stolen over plain HTTP or read by scripts."
                        ),
                    )
                )
            if re.search(r"&?http\.Server\s*\{", line):
                window = "\n".join(lines[lineno - 1:lineno + 15])
                if "ReadTimeout" in window or "WriteTimeout" in window:
                    continue
                findings.append(
                    Finding(
                        category="A02",
                        title="HTTP server without read/write timeouts",
                        severity="medium",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Set ReadTimeout and WriteTimeout (and IdleTimeout) "
                            "on http.Server — without them a slow client can "
                            "hold connections open forever (Slowloris)."
                        ),
                    )
                )
    if is_rust:
        for category, title, severity, pattern, recommendation in RUST_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
    if is_c or is_cpp or is_objc:
        for category, title, severity, pattern, recommendation in C_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
    if is_cpp:
        for category, title, severity, pattern, recommendation in CPP_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
    if is_objc:
        for category, title, severity, pattern, recommendation in OBJC_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
        # A02 — a URLSession challenge handler that accepts any server
        # trust. The handler spans lines, so it is checked with a window
        # below the didReceiveChallenge line: credentialForTrust with no
        # SecTrustEvaluate means the trust is never actually evaluated.
        for lineno, line in enumerate(lines, start=1):
            if line.strip().startswith("//"):
                continue
            if not re.search(r"didReceiveChallenge\s*:", line):
                continue
            window = "\n".join(lines[lineno:lineno + 12])
            if "credentialForTrust" not in window or "SecTrustEvaluate" in window:
                continue
            findings.append(
                Finding(
                    category="A02",
                    title="TLS trust accepted without evaluation (URLSession challenge handler)",
                    severity="high",
                    file=str(path),
                    line=lineno,
                    snippet=line.strip()[:160],
                    recommendation=(
                        "Never answer a challenge with credentialForTrust "
                        "without evaluating the trust first (SecTrustEvaluate "
                        "against the expected host / a pinned CA). An "
                        "unconditional useCredential lets anyone on the "
                        "network impersonate the server (MITM)."
                    ),
                )
            )
    if is_csharp:
        for category, title, severity, pattern, recommendation in CSHARP_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
    if is_swift:
        for category, title, severity, pattern, recommendation in SWIFT_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("//"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
        # A02 — a URLSession challenge handler that trusts any server
        # trust, and A08 — an NSKeyedUnarchiver opened without
        # requiresSecureCoding. Both span lines, so each is checked with
        # a window below its opening line (the same shape as the
        # Objective-C URLSession check above).
        for lineno, line in enumerate(lines, start=1):
            if line.strip().startswith("//"):
                continue
            if re.search(r"didReceiveChallenge\b", line):
                window = "\n".join(lines[lineno:lineno + 12])
                if "URLCredential(trust:" not in window or "SecTrustEvaluate" in window:
                    continue
                findings.append(
                    Finding(
                        category="A02",
                        title="TLS trust accepted without evaluation (URLSession challenge handler)",
                        severity="high",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Never answer a challenge with URLCredential(trust:) "
                            "without evaluating the trust first "
                            "(SecTrustEvaluateWithError against the expected "
                            "host / a pinned CA). An unconditional useCredential "
                            "lets anyone on the network impersonate the server "
                            "(MITM)."
                        ),
                    )
                )
            if re.search(r"NSKeyedUnarchiver\s*\(\s*forReading(?:With|From):", line):
                window = "\n".join(lines[lineno:lineno + 6])
                if "requiresSecureCoding" in window:
                    continue
                findings.append(
                    Finding(
                        category="A08",
                        title="NSKeyedUnarchiver without requiresSecureCoding",
                        severity="high",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Set unarchiver.requiresSecureCoding = true before "
                            "decoding, and decode only expected classes "
                            "(decodeTopLevelObject(of:forKey:)). Without secure "
                            "coding, an unarchiver can instantiate arbitrary "
                            "classes from untrusted data."
                        ),
                    )
                )
    if is_java or is_kotlin or is_scala:
        for category, title, severity, pattern, recommendation in JAVA_CHECKS + (KOTLIN_CHECKS if is_kotlin else []) + (SCALA_CHECKS if is_scala else []):
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("*"):
                    continue  # comments are documentation, not code
                if not pattern.search(line):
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
        # A05 — XML parser factory without disallow-doctype-decl (XXE),
        # A02 — a TrustManager whose checkServerTrusted body is empty
        # (trust-all), and A07 — a servlet Cookie without setHttpOnly /
        # setSecure. Each spans lines, so each is checked with a window
        # below its opening line (the same shape as the Go cookie/server
        # checks above).
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            if re.search(
                r"(?:DocumentBuilderFactory|SAXParserFactory|SAXTransformerFactory|TransformerFactory)\s*\.\s*newInstance\s*\(|XMLReaderFactory\s*\.\s*createXMLReader\s*\(",
                line,
            ):
                window = "\n".join(lines[lineno:lineno + 10])
                if "disallow-doctype-decl" in window or "ACCESS_EXTERNAL_DTD" in window:
                    continue  # DTDs are disabled — the secure pattern
                findings.append(
                    Finding(
                        category="A05",
                        title="XML parser without XXE protection (disallow-doctype-decl)",
                        severity="high",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Disable DTDs on the factory before parsing: "
                            "factory.setFeature(\"http://apache.org/xml/features/"
                            "disallow-doctype-decl\", true) (and for "
                            "TransformerFactory, ACCESS_EXTERNAL_DTD to \"\"). "
                            "Without it, an attacker-supplied document can read "
                            "local files or exhaust the parser (XXE / billion "
                            "laughs)."
                        ),
                    )
                )
            if re.search(r"checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{", line):
                # The body starts on the next non-blank, non-comment line:
                # if that line is the closing brace, the TrustManager
                # accepts every certificate.
                following = [
                    l.strip()
                    for l in lines[lineno:lineno + 3]
                    if l.strip() and not l.strip().startswith("//")
                ]
                if not following or following[0] != "}":
                    continue
                findings.append(
                    Finding(
                        category="A02",
                        title="TrustManager accepts all certificates (empty checkServerTrusted)",
                        severity="high",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Never ship an empty checkServerTrusted — it "
                            "disables certificate verification and lets anyone "
                            "on the network impersonate the server (MITM). "
                            "Validate the chain against the system trust store "
                            "or a pinned CA instead."
                        ),
                    )
                )
            if re.search(r"(?:new\s+)?\bCookie\s*\(", line):
                window = "\n".join(lines[lineno - 1:lineno + 8])
                if "setHttpOnly" in window and "setSecure" in window:
                    continue
                findings.append(
                    Finding(
                        category="A07",
                        title="Session cookie without HttpOnly or Secure flag",
                        severity="medium",
                        file=str(path),
                        line=lineno,
                        snippet=line.strip()[:160],
                        recommendation=(
                            "Call setHttpOnly(true) and setSecure(true) (and "
                            "set SameSite=Lax or Strict) on every session "
                            "cookie so it cannot be stolen over plain HTTP or "
                            "read by scripts."
                        ),
                    )
                )
    if is_json:
        for category, title, severity, pattern, recommendation in JSON_CHECKS:
            for lineno, line in enumerate(lines, start=1):
                m = pattern.search(line)
                if not m:
                    continue
                if title.startswith("Hardcoded secret") or title.startswith("Bearer token"):
                    # Placeholder values (YOUR_API_KEY, "test", ...) are
                    # documentation, not secrets.
                    value = m.group(1).lower()
                    if value in JSON_PLACEHOLDER_VALUES or any(
                        marker in value for marker in JSON_PLACEHOLDER_MARKERS
                    ):
                        continue
                if title.startswith("Plain HTTP"):
                    if any(h in line for h in ("localhost", "127.0.0.1", "w3.org")):
                        continue
                    # Documentation text (README content stored as data)
                    # is not fetched by the application — links inside it
                    # are not live HTTP requests.
                    if re.search(r'"(readme|description|documentation|long_description)"\s*:', line):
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
    if is_yaml and (is_workflow or is_action):
        # A `# zizmor: ignore[dangerous-triggers]` comment marks a
        # pull_request_target trigger as reviewed — the same signal the
        # security-inventory script records.
        reviewed = bool(re.search(
            r"#.*zizmor:\s*ignore\[[^\]]*\bdangerous-triggers\b", text
        ))
        for category, title, severity, pattern, recommendation in YAML_CHECKS:
            if title.startswith("Dangerous pull_request_target") and not is_workflow:
                continue  # actions have no triggers
            for lineno, line in enumerate(lines, start=1):
                if line.strip().startswith("#"):
                    continue  # comments are documentation, not config
                if not pattern.search(line):
                    continue
                if title.startswith("Dangerous pull_request_target") and reviewed:
                    continue  # reviewed and marked safe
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
        # A02 — the workflow tests a Python that no longer gets security
        # fixes. The value pattern below is the security-inventory's
        # (BSD 3-Clause): it reads python-version as a scalar, a bracket
        # list, or a block list under the key.
        seen_eol: set[str] = set()
        for value in re.finditer(
            r"""^[ \t-]*["']?python(?:[-_]version)?["']?:[ \t]*(\[[^\]]*\]|[^\n#]*(?:\n[ \t]*-[ \t]*["']?3\.[^\n]*)*)""",
            text, flags=re.M | re.I,
        ):
            for minor in sorted({int(m) for m in re.findall(r"(?<![\w.-])3\.(\d+)", value.group(1))}):
                version = f"3.{minor}"
                if version in seen_eol:
                    continue
                seen_eol.add(version)
                if PYTHON_END_OF_LIFE.get(version, "9999") > date.today().isoformat():
                    continue
                lineno = text.count("\n", 0, value.start()) + 1
                findings.append(
                    Finding(
                        category="A02",
                        title="Workflow tests end-of-life Python",
                        severity="low",
                        file=str(path),
                        line=lineno,
                        snippet=lines[lineno - 1].strip()[:160],
                        recommendation=(
                            f"Drop Python {version} from the test matrix: it has had no security "
                            f"fixes since {PYTHON_END_OF_LIFE[version]}. Test the versions the "
                            f"project still supports instead."
                        ),
                    )
                )
    if is_toml:
        # A02 — requires-python allows a Python that no longer gets security
        # fixes. Only an explicit specifier is flagged: a missing
        # requires-python means "any Python", which is a packaging choice,
        # not a version the project chose.
        match = re.search(r"""(?m)^\s*requires-python\s*=\s*["']([^"']+)["']""", text)
        if match:
            oldest = oldest_allowed_python(match.group(1))
            if oldest and PYTHON_END_OF_LIFE.get(oldest, "9999") <= date.today().isoformat():
                lineno = text.count("\n", 0, match.start()) + 1
                findings.append(
                    Finding(
                        category="A02",
                        title="Requires-Python allows end-of-life Python",
                        severity="low",
                        file=str(path),
                        line=lineno,
                        snippet=lines[lineno - 1].strip()[:160],
                        recommendation=(
                            "Raise requires-python to a version that still gets security fixes. "
                            f"Python {oldest} has had no security fixes since "
                            f"{PYTHON_END_OF_LIFE[oldest]} — neither the runtime nor the old "
                            f"releases of dependencies that dropped it."
                        ),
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
    if any(part in {"tests", "test", "__tests__", "spec"} for part in path.parts):
        return True
    stem = path.stem
    return (
        stem.startswith("test_")
        or stem.endswith("_test")
        or stem.endswith("_spec")
        or stem.endswith(".test")
        or stem.endswith(".spec")
    )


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
        if path.suffix in CODE_EXTENSIONS | HTML_EXTENSIONS | CSS_EXTENSIONS | PHP_EXTENSIONS | JSON_EXTENSIONS | YAML_EXTENSIONS | TOML_EXTENSIONS | RUBY_EXTENSIONS | GO_EXTENSIONS | JAVA_EXTENSIONS | KOTLIN_EXTENSIONS | RUST_EXTENSIONS | C_EXTENSIONS | CPP_EXTENSIONS | OBJC_EXTENSIONS | CSHARP_EXTENSIONS | SCALA_EXTENSIONS | SWIFT_EXTENSIONS or path.name in REQUIREMENTS_NAMES:
            findings.extend(scan_file(path))
    return findings


# ---------------------------------------------------------------------------
# AI triage (optional --ai-triage, off by default)
#
# After the regex scan, each finding plus its surrounding code goes to
# Gemini for a verdict: true positive / false positive / uncertain, with
# one line of reasoning. The scanner stays dependency-free (stdlib only:
# urllib). The key is the user's own Gemini key (BYOK, same pattern as
# the Digest Unsubscriber add-on) from the GEMINI_API_KEY environment
# variable — never hardcoded, never read from anywhere else.
# ---------------------------------------------------------------------------

GEMINI_MODEL = "gemini-3.5-flash-lite"
GEMINI_API_URL = (
    f"https://generativelanguage.googleapis.com/v1beta/models/"
    f"{GEMINI_MODEL}:generateContent"
)
# Findings per Gemini call. Grouped by file, chunked at this size: a
# 10-finding prompt stays small and the reply stays parseable, while
# one call per finding would cost a call per finding (269 calls for the
# examples directory alone).
TRIAGE_BATCH_SIZE = 10


class TriageError(Exception):
    """One Gemini call failed. Findings are kept without verdicts."""


def _finding_context(path: str, lineno: int, radius: int = 3) -> list[str]:
    """The flagged line plus `radius` lines either side, `>>>` on the flag."""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    start = max(0, lineno - 1 - radius)
    end = min(len(lines), lineno + radius)
    out = []
    for i in range(start, end):
        marker = ">>>" if i == lineno - 1 else "   "
        out.append(f"{marker} {i + 1}: {lines[i]}")
    return out


def build_triage_prompt(batch: list[Finding]) -> str:
    """One prompt for a batch of findings from the same file."""
    parts = [
        "You are triaging findings from a regex-based static security scanner. "
        "For each finding, judge whether the flagged code is a real security issue.",
        "Reply with JSON only, in exactly this shape:",
        '{"verdicts": [{"verdict": "true_positive" | "false_positive" | "uncertain", "reason": "one short sentence"}]}',
        "One entry per finding, in the same order as listed. \"false_positive\" "
        "means the code is safe as written — for example the match is only "
        "mentioned in a string, a comment, or documentation, or it is test or "
        "example data. \"uncertain\" means you cannot tell from the context given.",
        "",
        "Findings:",
    ]
    for idx, finding in enumerate(batch, start=1):
        parts.append(f"{idx}. [{finding.category}] {finding.title} ({finding.severity})")
        parts.append(f"   {finding.file}:{finding.line}: {finding.snippet}")
        for ctx in _finding_context(finding.file, finding.line):
            parts.append(f"   {ctx}")
    return "\n".join(parts)


def _gemini_text(payload: dict) -> str | None:
    """The model's reply text out of a generateContent response envelope."""
    try:
        return payload["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError):
        return None


def _call_gemini(prompt: str, api_key: str, timeout: int = 30) -> str:
    """One generateContent call; returns the model's reply text.

    Raises TriageError on any failure (bad key, quota, network, empty
    reply) — the caller keeps the findings and notes the failure.
    """
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }).encode("utf-8")
    request = urllib.request.Request(
        GEMINI_API_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            error = json.loads(exc.read().decode("utf-8", errors="replace"))
            detail = error.get("error", {}).get("message", "")
        except Exception:
            pass
        raise TriageError(
            f"Gemini API returned HTTP {exc.code}"
            + (f": {detail}" if detail else "")
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TriageError(f"could not reach the Gemini API ({exc})")
    text = _gemini_text(payload)
    if text is None:
        raise TriageError("the Gemini API reply had no text")
    return text


def parse_triage_response(text: str, expected: int) -> list[dict]:
    """Parse the model's reply into one {verdict, reason} per finding.

    Returns exactly `expected` entries; anything unparseable becomes
    "uncertain" so a bad reply never drops a finding.
    """
    data = None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            try:
                data = json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                data = None
    entries = data.get("verdicts", []) if isinstance(data, dict) else []
    verdicts: list[dict] = []
    for i in range(expected):
        if i < len(entries) and isinstance(entries[i], dict):
            verdict = str(entries[i].get("verdict", "")).strip().lower()
            reason = str(entries[i].get("reason", "")).strip()
            if verdict not in ("true_positive", "false_positive", "uncertain"):
                verdict = "uncertain"
                reason = reason or "The AI reply gave an unrecognized verdict."
            verdicts.append({"verdict": verdict, "reason": reason or "No reason given."})
        else:
            verdicts.append({
                "verdict": "uncertain",
                "reason": "The AI reply could not be parsed for this finding.",
            })
    return verdicts


def triage_findings(findings: list[Finding], api_key: str) -> list[str]:
    """Send findings to Gemini in batches; attach verdicts to the findings.

    Returns a list of short failure notes (empty when everything worked).
    A failed call leaves its findings without verdicts — the scan results
    are never lost because triage failed.
    """
    notes: list[str] = []
    by_file: dict[str, list[Finding]] = {}
    for finding in findings:
        by_file.setdefault(finding.file, []).append(finding)
    for path in sorted(by_file):
        batch_list = by_file[path]
        for start in range(0, len(batch_list), TRIAGE_BATCH_SIZE):
            batch = batch_list[start:start + TRIAGE_BATCH_SIZE]
            try:
                text = _call_gemini(build_triage_prompt(batch), api_key)
            except TriageError as exc:
                notes.append(f"AI triage failed for {path}: {exc}")
                continue
            for finding, verdict in zip(batch, parse_triage_response(text, len(batch))):
                finding.ai_verdict = verdict["verdict"]
                finding.ai_reasoning = verdict["reason"]
    return notes


def resolve_api_key() -> str:
    """Gemini API key for --ai-triage, in priority order.

    1. GEMINI_API_KEY environment variable.
    2. Ask interactively (no echo via getpass, plain input as fallback).
       The prompted key lives only in memory for this run — it is never
       saved to disk, and there is no offer to save it.
    Returns "" when no key is available: the variable is unset and stdin
    is not a TTY (so there is nobody to ask), or the user entered nothing.
    The caller then prints the error message telling them to set
    GEMINI_API_KEY and where to get a key.
    """
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if key:
        return key
    if not sys.stdin.isatty():
        return ""
    print(
        "No GEMINI_API_KEY set. Get a key free at Google AI Studio: "
        "https://aistudio.google.com",
        file=sys.stderr,
    )
    try:
        key = getpass.getpass("Gemini API key: ")
    except Exception:
        try:
            key = input("Gemini API key: ")
        except EOFError:
            return ""
    return key.strip()


# ---------------------------------------------------------------------------
# SARIF output (optional --sarif, off by default)
#
# Emits the same findings as --json, but as a SARIF 2.1.0 document so the
# results can be uploaded to GitHub code scanning (see README.md). The
# document is printed to stdout; the exit code is the same as text/JSON
# mode (1 when findings are reported, else 0).
#
# Severity mapping (pinned; also documented in README.md):
#   critical / high -> SARIF level "error"
#   medium          -> "warning"
#   low             -> "note"
# A finding whose confidence is "uncertain" is capped at level "note"
# whatever its severity — the level says how sure the scanner is, not
# just how bad the pattern would be. An AI triage verdict never changes
# the level; it is carried in the result's properties instead.
# ---------------------------------------------------------------------------

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_TOOL_NAME = "owasp-top10-scanner"
SARIF_INFORMATION_URI = "https://github.com/jeremythomaspeters/owasp-top10-scanner"

# Every check list, in one place, so the SARIF rules array covers every
# check the scanner can report. The tuples are (category, title,
# severity, regex, recommendation), as defined above.
ALL_CHECK_LISTS = (
    CHECKS, CSS_CHECKS, HTML_CHECKS, PHP_CHECKS, JSON_CHECKS, YAML_CHECKS,
    RUBY_CHECKS, GO_CHECKS, JAVA_CHECKS, KOTLIN_CHECKS, RUST_CHECKS,
    C_CHECKS, CPP_CHECKS, OBJC_CHECKS, CSHARP_CHECKS, SCALA_CHECKS,
    SWIFT_CHECKS,
)

# Checks that are not in a check list: the inline Finding() calls in
# scan_file (multi-line or file-level checks that a single regex cannot
# express). Same tuple shape minus the regex, with the recommendation
# copied from the Finding() call — the two end-of-life-Python ones are
# dynamic in the code (they name the version), so the rule text here is
# the version-free form. Keep this table in sync with scan_file: the
# tests assert every finding's ruleId is present in the rules array.
INLINE_SARIF_RULES = [
    ("A01", "Form without CSRF token", "medium",
     "Add a CSRF token hidden field to the form and validate it server-side. "
     "Without one, another site can submit the form as the logged-in user."),
    ("A07", "Session cookie without HttpOnly or Secure flag", "medium",
     "Set HttpOnly and Secure (and SameSite=Lax or Strict) on every session "
     "cookie so it cannot be stolen over plain HTTP or read by scripts."),
    ("A02", "HTTP server without read/write timeouts", "medium",
     "Set ReadTimeout and WriteTimeout (and IdleTimeout) on http.Server — "
     "without them a slow client can hold connections open forever (Slowloris)."),
    ("A02", "TLS trust accepted without evaluation (URLSession challenge handler)", "high",
     "Never answer a challenge with credentialForTrust without evaluating the "
     "trust first (SecTrustEvaluate against the expected host / a pinned CA). "
     "An unconditional useCredential lets anyone on the network impersonate "
     "the server (MITM)."),
    ("A08", "NSKeyedUnarchiver without requiresSecureCoding", "high",
     "Set unarchiver.requiresSecureCoding = true before decoding, and decode "
     "only expected classes (decodeTopLevelObject(of:forKey:)). Without secure "
     "coding, an unarchiver can instantiate arbitrary classes from untrusted data."),
    ("A05", "XML parser without XXE protection (disallow-doctype-decl)", "high",
     "Disable DTDs on the factory before parsing: "
     "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", "
     "true) (and for TransformerFactory, ACCESS_EXTERNAL_DTD to \"\"). Without "
     "it, an attacker-supplied document can read local files or exhaust the "
     "parser (XXE / billion laughs)."),
    ("A02", "TrustManager accepts all certificates (empty checkServerTrusted)", "high",
     "Never ship an empty checkServerTrusted — it disables certificate "
     "verification and lets anyone on the network impersonate the server "
     "(MITM). Validate the chain against the system trust store or a pinned "
     "CA instead."),
    ("A02", "Workflow tests end-of-life Python", "low",
     "Drop end-of-life Python versions from the test matrix: they have had no "
     "security fixes. Test the versions the project still supports instead."),
    ("A02", "Requires-Python allows end-of-life Python", "low",
     "Raise requires-python to a version that still gets security fixes."),
]

_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _sarif_rule_id(category: str, title: str) -> str:
    """Stable rule id for a check: a slug of category + title.

    The scheme is fixed so the same check always produces the same id
    across runs and across SARIF uploads (GitHub uses the id to track an
    alert over time): lowercase, every run of non-alphanumeric characters
    becomes one hyphen, leading/trailing hyphens stripped. E.g.
    ("A05", "SQL query built with string interpolation") becomes
    "a05-sql-query-built-with-string-interpolation".
    """
    return re.sub(r"[^a-z0-9]+", "-", f"{category}-{title}".lower()).strip("-")


def _sarif_level(severity: str) -> str:
    """SARIF level for a finding severity (see the mapping above)."""
    return _SARIF_LEVELS[severity]


def sarif_rules() -> list[dict]:
    """One SARIF rule per scanner check, deduplicated by (category, title).

    The same check is defined in more than one check list (e.g. the weak
    hash check lives in CHECKS, PHP_CHECKS, and C_CHECKS); it appears once
    here. Rules are sorted by (category, title) so the array is identical
    on every run.
    """
    seen: dict[tuple[str, str], tuple[str, str]] = {}
    for checks in ALL_CHECK_LISTS:
        for category, title, severity, _pattern, recommendation in checks:
            seen.setdefault((category, title), (severity, recommendation))
    for category, title, severity, recommendation in INLINE_SARIF_RULES:
        seen.setdefault((category, title), (severity, recommendation))
    rules = []
    for (category, title), (severity, recommendation) in sorted(seen.items()):
        rules.append({
            "id": _sarif_rule_id(category, title),
            "shortDescription": {"text": title},
            "fullDescription": {"text": recommendation},
            "defaultConfiguration": {"level": _sarif_level(severity)},
            "properties": {"category": category, "severity": severity},
        })
    return rules


def _sarif_relative_uri(file: str, base: Path) -> str:
    """A finding's file as a URI relative to the scan root.

    SARIF locations must be relative (never an absolute path, which would
    leak the machine's directory layout). A path that would escape the
    scan root ("../...") falls back to its bare file name.
    """
    try:
        rel = os.path.relpath(file, str(base))
    except ValueError:
        return Path(file).name
    if rel == ".." or rel.startswith(".." + os.sep):
        return Path(file).name
    return rel.replace(os.sep, "/")


def build_sarif(findings: list[Finding], root: Path) -> dict:
    """Build the SARIF 2.1.0 document for already-filtered findings.

    `root` is the scan root from the command line: a directory, or the
    file itself when a single file was scanned (then its parent directory
    is the base the relative URIs resolve against, via SRCROOT).
    """
    base = root if root.is_dir() else root.parent
    rules = sarif_rules()
    results = []
    for f in findings:
        # Uncertain findings are still reported, capped at "note".
        level = _sarif_level(f.severity)
        if f.confidence == "uncertain":
            level = "note"
        properties: dict[str, str] = {
            "confidence": f.confidence,
            "recommendation": f.recommendation,
        }
        if f.note:
            properties["note"] = f.note
        if f.ai_verdict:
            properties["ai_verdict"] = f.ai_verdict
            properties["ai_reasoning"] = f.ai_reasoning
        results.append({
            "ruleId": _sarif_rule_id(f.category, f.title),
            "level": level,
            "message": {"text": f"{f.title}: {f.snippet}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _sarif_relative_uri(f.file, base),
                        "uriBaseId": "SRCROOT",
                    },
                    "region": {"startLine": f.line},
                },
            }],
            "properties": properties,
        })
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": SARIF_TOOL_NAME,
                "version": VERSION,
                "informationUri": SARIF_INFORMATION_URI,
                "rules": rules,
            }},
            "originalUriBaseIds": {
                "SRCROOT": {"uri": "file://" + str(base.resolve()) + "/"},
            },
            "results": results,
        }],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"owasp-top10-scanner {VERSION} — static checks for the OWASP Top 10 (2025)."
    )
    parser.add_argument("path", help="file or directory to scan")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="emit findings as JSON")
    output.add_argument(
        "--sarif", action="store_true",
        help="emit findings as SARIF 2.1.0 JSON (for GitHub code scanning); "
        "cannot be combined with --json",
    )
    parser.add_argument(
        "--min-severity", default="low",
        choices=list(SEVERITY_RANK),
        help="only report findings at or above this severity (default: low)",
    )
    parser.add_argument(
        "--include-tests", action="store_true",
        help="also scan test files and test directories (skipped by default)",
    )
    parser.add_argument(
        "--ai-triage", action="store_true",
        help="ask Gemini to judge each finding (uses GEMINI_API_KEY, or "
        "asks for your key interactively; findings are still reported "
        "if the API call fails)",
    )
    args = parser.parse_args(argv)

    api_key = resolve_api_key() if args.ai_triage else ""
    if args.ai_triage and not api_key:
        print(
            "error: --ai-triage needs a Gemini API key. Set the "
            "GEMINI_API_KEY environment variable (get a key free at "
            "Google AI Studio: https://aistudio.google.com).",
            file=sys.stderr,
        )
        return 2

    root = Path(args.path)
    if not root.exists():
        print(f"error: no such file or directory: {root}", file=sys.stderr)
        return 2

    findings = scan_path(root, include_tests=args.include_tests)
    threshold = SEVERITY_RANK[args.min_severity]
    findings = [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line))

    triage_notes: list[str] = []
    if args.ai_triage:
        triage_notes = triage_findings(findings, api_key)

    if args.sarif:
        print(json.dumps(build_sarif(findings, root), indent=2))
        for note in triage_notes:
            print(f"Note: {note}", file=sys.stderr)
    elif args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        for note in triage_notes:
            print(f"Note: {note}", file=sys.stderr)
    else:
        if not findings:
            print("Summary: No findings. (Heuristics only — a clean scan is not proof of security.)")
        for f in findings:
            header = f"[{f.severity.upper()}] {f.category} — {f.title}"
            if f.confidence == "uncertain":
                header += " [POSSIBLE FALSE POSITIVE]"
            print(header)
            print(f"  {f.file}:{f.line}: {f.snippet}")
            if f.confidence == "uncertain":
                print(f"  Possible false positive: {f.note}")
            if f.ai_verdict:
                print(f"  AI triage: {f.ai_verdict.replace('_', ' ').title()} — {f.ai_reasoning}")
            print(f"  Fix: {f.recommendation}\n")
        if findings:
            by_category: dict[str, int] = {}
            for f in findings:
                by_category[f.category] = by_category.get(f.category, 0) + 1
            print("Summary:", ", ".join(f"{c}: {n}" for c, n in sorted(by_category.items())))
        for note in triage_notes:
            print(f"Note: {note}")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
