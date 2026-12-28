# OWASP Top 10 Scanner

A small, dependency-free static scanner that checks Python, JavaScript/TypeScript,
HTML, CSS, PHP, JSON, Ruby, Go, Java, Kotlin, Rust, C, C++, Objective-C, C#,
Scala, and Swift code, plus GitHub Actions workflows (YAML) and Python packaging metadata (TOML), against the **OWASP Top 10 (2025)** — the ten most critical security risks to
web applications, ordered by prevalence and impact.

This is a learning tool and a first line of defence, not a replacement for a real
security review. Every finding is a heuristic: read the surrounding code before
reporting or fixing it. A clean scan is not proof of security.

## The OWASP Top 10 (2025)

| ID | Vulnerability | Core Risk |
|----|---------------|-----------|
| A01 | Broken Access Control | Users act outside intended permissions (e.g. viewing another user's private records or accessing admin endpoints). |
| A02 | Security Misconfiguration | Insecure defaults, exposed admin panels, verbose errors, open cloud storage. |
| A03 | Software Supply Chain Failures | Compromised libraries, malicious package updates, poisoned container images. |
| A04 | Cryptographic Failures | Weak algorithms (MD5, SHA1), unencrypted traffic, plaintext secrets. |
| A05 | Injection | Untrusted input executed as code (SQL injection, command injection, XSS). |
| A06 | Insecure Design | Architecture/business-logic flaws no amount of clean code fixes (e.g. unlimited reservations). |
| A07 | Authentication Failures | Weak identity verification or session handling; brute force, session hijacking. |
| A08 | Software or Data Integrity Failures | Trusting code, updates, or serialized data without verifying tampering. |
| A09 | Security Logging and Alerting Failures | Missing logs or slow alerts let attackers persist undetected. |
| A10 | Mishandling of Exceptional Conditions | Failing open on errors; crashes or bypassed checks in unexpected states. |

Source: [OWASP Top 10](https://github.com/OWASP/Top10/)

## Usage

```bash
# Scan a file or directory
python scanner.py examples/vulnerable.py
python scanner.py examples/vulnerable.js
python scanner.py examples/vulnerable.html
python scanner.py examples/vulnerable.css
python scanner.py examples/vulnerable.php
python scanner.py examples/vulnerable.json
python scanner.py examples/vulnerable.rb
python scanner.py examples/vulnerable.toml
python scanner.py examples/.github/workflows/vulnerable.yml
python scanner.py /path/to/your/project

# Only show high severity and above, as JSON (for CI)
python scanner.py /path/to/your/project --min-severity high --json

# Scan test files too (skipped by default — fixtures use fake URLs and
# dummy secrets on purpose, which trips the heuristics)
python scanner.py /path/to/your/project --include-tests

# Ask Gemini to judge each finding (optional, off by default)
python scanner.py /path/to/your/project --ai-triage
```

## "Possible false positive" findings

The scanner is a regex heuristic, and it says so when a finding may be a
false positive. A
finding whose match is only mentioned inside a string literal — documentation,
an error message, a check definition — is still reported, but marked
`[POSSIBLE FALSE POSITIVE]` with `"confidence": "uncertain"` in JSON, plus a short note
explaining why. A real call on its own line is reported as usual. The label
is not a removal: the finding still counts in the summary. Value-based
checks (a hardcoded secret, a plain-HTTP URL) are never marked possible false positives just
for being in a string — for those, the string is the value.

## AI triage (--ai-triage)

After the regex scan, `--ai-triage` sends each finding plus its surrounding
code to Gemini (model `gemini-3.5-flash-lite`) for a verdict — true positive,
false positive, or uncertain — with one line of reasoning, shown next to the
finding (`"ai_verdict"` / `"ai_reasoning"` in JSON). Findings are batched per
file (up to 10 per call) to keep the number of calls down. If the API call
fails (bad key, quota, network), the findings are still shown without
verdicts, plus a short note saying why.

The key is yours (BYOK): the scanner first reads the `GEMINI_API_KEY`
environment variable. If it is not set, it asks for the key interactively
(typed without echo) and uses it for that run only. A key entered at the
prompt is never saved to disk — no config file, no `.env` write, and the
scanner never offers to save it. Get a key free at Google AI Studio:
https://aistudio.google.com.

Exit code is `1` when findings are reported at or above the minimum severity,
`0` when clean — so it can gate a CI pipeline. Test files (`tests/`,
`test_*.py`, `*_test.js`, `*.spec.ts`, `conftest.py`, and friends) are skipped by default
for the same reason: their fixtures are deliberately fake. Scanning a single
file directly always scans it, even if it is a test file.

## SARIF output (--sarif)

`--sarif` prints the same findings as `--json`, but as a SARIF 2.1.0
document, so the results can be uploaded to GitHub code scanning. The exit
code is the same as the other modes (`1` when findings are reported, `0`
when clean), and `--min-severity` filters the results the same way.
`--sarif` and `--json` cannot be combined; passing both is an error.

Severity mapping: `critical` / `high` become SARIF level `"error"`,
`medium` becomes `"warning"`, `low` becomes `"note"`. A finding whose
confidence is `"uncertain"` (a `[POSSIBLE FALSE POSITIVE]`) is capped at
`"note"` whatever its severity. Each result carries the finding's
`confidence` and, when present, the AI triage verdict (`ai_verdict` /
`ai_reasoning`) in its `properties`; the verdict never changes the level.

Locations are relative to the scan root, never absolute paths: the
document's `originalUriBaseIds` has a `SRCROOT` entry for the scanned
directory (or the scanned file's parent directory), and each result's
`artifactLocation.uri` is relative to it. Rule ids are stable slugs of
the check's category and title (e.g. `a05-sql-query-built-with-string-interpolation`),
so GitHub tracks the same check across runs.

Upload the results in a workflow:

```yaml
- name: Scan with owasp-top10-scanner
  run: python scanner.py . --sarif > results.sarif || true
- name: Upload SARIF to code scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

(`|| true` keeps the step from failing the job when the scanner exits `1`
on findings — the upload step still runs and the findings show up in the
Security tab.)

## What it checks

| Category | Example patterns flagged |
|----------|--------------------------|
| A01 | Web routes (flagged for authorization review), forms without a CSRF token, PHP `include($_GET[...])`, `extract($_POST)`, open redirects, Rails `skip_before_action :verify_authenticity_token` / `:authenticate_user!` |
| A02 | `DEBUG = True`, wildcard CORS (`*`), `requires-python` allowing end-of-life Python, workflows testing end-of-life Python, Rails `force_ssl = false`, `config.hosts.clear`, Go `InsecureSkipVerify: true`, weak TLS versions, `http.ListenAndServe` / `http.Server` without timeouts, Go wildcard CORS, `net/http/pprof` / `/debug/` endpoints, Java `SSLContext.getInstance("TLSv1")` / `"SSL"`, hostname verification disabled (`new NoopHostnameVerifier()`, `ALLOW_ALL_HOSTNAME_VERIFIER`), a `TrustManager` with an empty `checkServerTrusted` |
| A03 | Unpinned versions in `requirements.txt` |
| A04 | `hashlib.md5` / `sha1`, PHP `md5()` / `sha1()`, Ruby `Digest::MD5` / `Digest::SHA1`, Go `crypto/md5` / `sha1` / `des` / `rc4` imports, `math/rand` for token/secret/password values, JWT `SigningMethodNone` or HMAC with a hardcoded key, Go hardcoded secrets in `:=` declarations and map literals, ECB ciphers, hardcoded secrets, `http://` URLs (including mixed content in HTML and CSS; `w3.org` namespace identifiers and XML parser feature names like `http://apache.org/xml/features/disallow-doctype-decl` are skipped), secrets / Bearer tokens / `http://` URLs in JSON (placeholder values like `YOUR_API_KEY` are skipped), Java `MessageDigest.getInstance("MD5" / "SHA-1")`, Apache Commons Codec `DigestUtils.getMd5Digest` / `getSha1Digest` / `md5Hex` / `sha1Hex`, Guava `Hashing.md5` / `sha1`, `Cipher.getInstance` with DES / RC4 / ECB, `java.util.Random` / `Math.random` / seeded `Random(n)` for token/secret/password values, JWT `Algorithm.none()` or a hardcoded signing key, Java/Kotlin hardcoded secrets in map `put("password", "...")` / `mapOf("token" to "...")` form |
| A05 | SQL injection: string formatting/concatenation in `execute()`/`executemany()`, Django `.raw()`/`.extra()`, SQLAlchemy `text()`, JS template literals in `query()`/`raw()`, PHP `mysqli_query()`/`->query()`/`->prepare()` with interpolated variables, Ruby interpolation in `where()`/`find_by_sql()`/`execute()` and in backticks/`%x`/`system()`/`exec()`, Go `fmt.Sprintf` or concatenation into `db.Query()`/`Exec()`, `instance_eval` with interpolation, `.send(params[...])`; `shell=True`, `eval()`/`exec()` (not `RegExp.exec()` or `exec()` method definitions), Go `exec.Command` built with interpolation or `sh -c`, `text/template` for HTML output, `innerHTML`, Ruby `.html_safe` / `raw()`, inline event handlers, `javascript:` URLs, unsandboxed `<iframe>`, `target="_blank"` without `rel="noopener"`, CSS value-attribute selectors (exfiltration), `expression()` / `behavior:` in CSS, PHP `echo $_GET` (XSS), PHP `system()` / `shell_exec()`, Java `String.format("SELECT...")`, concatenation into JDBC `executeQuery()`/`executeUpdate()` or JPA `createQuery()`/`createNativeQuery()`, `Runtime.exec` / `ProcessBuilder` built with concatenation or a shell `-c`, Kotlin `$name` / `${name}` templates in SQL or shell commands, XML parsers without `disallow-doctype-decl` (XXE) |
| A06 | Login routes without rate limiting (review prompt) |
| A07 | Hardcoded `SECRET_KEY`, session cookies without `HttpOnly`/`Secure`, password inputs with autocomplete on, Go `bcrypt.MinCost` or cost below 10, Go session cookies without `HttpOnly`/`Secure`, Java `BCryptPasswordEncoder(n)` / `BCrypt.gensalt(n)` with a cost below 10, servlet `Cookie` without `setHttpOnly` / `setSecure` |
| A08 | `pickle.loads`, `yaml.load` (use `yaml.safe_load`), Ruby `YAML.load` / `Marshal.load`, Go `gob.NewDecoder` on untrusted input, PHP `unserialize($_POST[...])`, `pull_request_target` triggers, unpinned GitHub Actions (pin to a full commit SHA; a `# zizmor: ignore[dangerous-triggers]` comment marks a trigger as reviewed), PyPI/npm publish with a long-lived token (use trusted publishing), Java `ObjectInputStream` / `XMLDecoder` / XStream `fromXML`, Jackson `enableDefaultTyping` / `activateDefaultTyping`, SnakeYAML `Yaml().load()` |
| A09 | Auth exceptions handled without logging, Go passwords/secrets/tokens passed to a `log.*` / `slog.*` call, Java/Kotlin passwords/secrets/tokens passed to a `log.*` / `logger.*` call or printed with `System.out.println` |
| A10 | Bare `except:`, error handlers that return success (fail open), Go SSRF: `http.Get`/`Post`/`Head` or `client.Get`/`Post`/`Head` with a non-literal URL, `http.NewRequest` with a variable URL, Java/Kotlin SSRF: `new URL(variable).openConnection()` / `openStream()` / `URL(variable).readText()`, Apache `HttpGet`/`HttpPost`, `RestTemplate`, or `URI.create` with a non-literal URL |

## Secure vs. vulnerable examples

`examples/vulnerable.py` and `examples/secure.py` show the same code both ways,
one weakness at a time — weak hash vs. Argon2, SQL formatting vs. parameterized
queries, `pickle.loads` vs. `yaml.safe_load`, fail-open vs. fail-closed error
handling, and more. Try it:

```bash
python scanner.py examples/vulnerable.py   # expect findings
python scanner.py examples/secure.py       # expect none
python scanner.py examples/vulnerable.rb   # expect findings
python scanner.py examples/secure.rb       # expect none
python scanner.py examples/vulnerable.go   # expect findings
python scanner.py examples/secure.go       # expect none
python scanner.py examples/vulnerable.java   # expect findings
python scanner.py examples/secure.java       # expect none
python scanner.py examples/vulnerable.kt   # expect findings
python scanner.py examples/secure.kt       # expect none
python scanner.py examples/vulnerable.rs   # expect findings
python scanner.py examples/secure.rs       # expect none
python scanner.py examples/vulnerable.c    # expect findings
python scanner.py examples/secure.c        # expect none
python scanner.py examples/vulnerable.cpp  # expect findings
python scanner.py examples/secure.cpp      # expect none
python scanner.py examples/vulnerable.m    # expect findings
python scanner.py examples/secure.m        # expect none
python scanner.py examples/vulnerable.cs   # expect findings
python scanner.py examples/secure.cs       # expect none
python scanner.py examples/vulnerable.scala   # expect findings
python scanner.py examples/secure.scala       # expect none
python scanner.py examples/vulnerable.swift   # expect findings
python scanner.py examples/secure.swift       # expect none
python scanner.py examples/.github/workflows/vulnerable.yml   # expect findings
python scanner.py examples/.github/workflows/secure.yml       # expect none
python scanner.py examples/vulnerable.toml   # expect findings
python scanner.py examples/secure.toml       # expect none
```

The workflow pair in `examples/.github/workflows/` does the same for CI: a
`pull_request_target` trigger with unpinned actions, a PyPI/npm publish with
stored tokens, and a test matrix on end-of-life Python vs. `pull_request`
with SHA-pinned actions, trusted publishing, and a supported Python. The
TOML pair does the same for packaging: `requires-python` allowing Python 3.8
vs. 3.11 or newer.

## Sample scans of real projects

Triaged scans of real codebases, with what was found and what it actually
meant — the scanner's job is to narrow a large project down to the lines
worth a human reading:

- [`examples/excalidraw-scan-2026-12-13.md`](examples/excalidraw-scan-2026-12-13.md) — 12 findings, 0 confirmed vulnerabilities
- [`examples/devvit-scan-2026-12-13.md`](examples/devvit-scan-2026-12-13.md) — 5 findings, 0 confirmed vulnerabilities
- [`examples/mastodon-scan-2026-12-20.md`](examples/mastodon-scan-2026-12-20.md) — 19 findings, 0 confirmed vulnerabilities
- [`examples/mastodon-backend-scan-2026-12-20.md`](examples/mastodon-backend-scan-2026-12-20.md) — Ruby backend, 106 findings, 0 confirmed vulnerabilities
- [`examples/spannercg-scan-2026-12-20.md`](examples/spannercg-scan-2026-12-20.md) — 37 findings, 0 confirmed vulnerabilities
- [`examples/malwarebytes-mbvpn-linux-scan-2026-12-22.md`](examples/malwarebytes-mbvpn-linux-scan-2026-12-22.md) — Go code, 12 findings (all unpinned first-party actions), 0 confirmed vulnerabilities
- [`examples/open-source-readiness-scan-2026-12-22.md`](examples/open-source-readiness-scan-2026-12-22.md) — Docs site, 1 finding (false positive), 0 confirmed vulnerabilities
- [`examples/cyclonedx-core-java-scan-2026-12-22.md`](examples/cyclonedx-core-java-scan-2026-12-22.md) — Java SBOM library, 243 findings (231 false positives, 12 acceptable by design), 0 confirmed vulnerabilities
- [`examples/s3mock-scan-2026-12-22.md`](examples/s3mock-scan-2026-12-22.md) — Java S3 mock, 35 findings (70 with tests), 0 confirmed vulnerabilities
- [`examples/openai-python-scan-2026-12-25.md`](examples/openai-python-scan-2026-12-25.md) — Official OpenAI Python SDK, 41 findings (1,100 with tests), 0 confirmed vulnerabilities

## Prevention cheat sheet

| ID | Developer prevention |
|----|----------------------|
| A01 | Deny access by default unless explicitly public. Centralize authorization logic and enforce record-level ownership checks on every request. |
| A02 | Automate hardened server builds, disable debug mode and unused features in production, run cloud posture scanners in CI/CD. |
| A03 | Pin lockfile versions, maintain a Software Bill of Materials (SBOM), automate dependency scanning (Dependabot, Snyk). |
| A04 | Enforce TLS for all data in transit, hash passwords with Argon2, store keys in dedicated secret managers. |
| A05 | Separate data from commands with parameterized queries, validate input on the backend, encode output. |
| A06 | Threat-model before writing code, establish secure design patterns, write tests for abuse cases. |
| A07 | Enforce MFA, rate-limit login attempts, invalidate session tokens immediately on logout. |
| A08 | Verify digital signatures on updates and artifacts, secure CI/CD pipelines, avoid deserializing untrusted data. |
| A09 | Log all authentication, access-control, and validation failures to a centralized, tamper-resistant system with real-time alerts. |
| A10 | Design systems to fail closed (deny access on error), catch exceptions gracefully, test edge cases like oversized payloads. |

## Tools and resources

- **OWASP Top 10** — https://owasp.org/www-project-top-ten/ (full documentation)
- **OWASP Cheat Sheet Series** — https://cheatsheetseries.owasp.org/ (secure implementation patterns)
- **ZAP by Checkmarx** — https://www.zaproxy.org/ (free dynamic scanner; point it at a running app)
- **OWASP Juice Shop** — https://owasp.org/www-project-juice-shop/ (intentionally vulnerable app to practice on)
- **Dependabot / Snyk / pip-audit** — automated dependency scanning for A03
- **Bandit** — https://bandit.readthedocs.io/ (Python-specific static analysis; a good next step beyond this scanner)
- **Semgrep** — https://semgrep.dev/ (pattern-based static analysis with community rules)

## Stay safe from scams

Scammers pretend to be banks, government agencies, police, delivery companies, businesses — even family members — to get you to send money or hand over personal information. Their tools keep getting better: spoofed phone numbers, convincing emails and texts, fake websites, and AI-generated voices and videos that look and sound real.

If someone contacts you out of the blue and pressures you to act right now, assume it is a scam until you have verified it yourself.

**Lines scammers use**

- Your account has been compromised.
- Your money is not safe where it is.
- Move your money to protect it from fraud.
- Verify your identity by sharing a security code.
- Do not tell anyone about this conversation.
- A family member needs emergency money.

They are all built to create fear and urgency, so you act before you think.

**Before you send money or share information**

- Stop and think.
- Do not trust caller ID, a text, or an email on its own.
- Do not click unexpected links or scan QR codes.
- Never share passwords, one-time passcodes, debit card PINs, or security codes.

**Holiday scams to watch for**

- **Imposters posing as the Postal Service.** A fake "delivery notification failure" from someone pretending to be USPS or another trusted organization is an imposter trying to steal your personal information — and once they have that, your money is next.
- **Unsolicited offers.** Most are not worth your time. Delete them, do not answer the phone, or throw them away.
- **Bogus charities.** Check that a charity is real before donating. Never donate cash; make checks payable to the organization, never to an individual.
- **Fake stamps.** Stamps offered at a huge discount are most likely counterfeit. Buy stamps at the Post Office or from approved providers, including big-box retailers.
- **Mail and package thieves.** Do not leave packages unattended. Use USPS services to keep your mail and packages secure.

**AI deepfakes**

- Deepfakes are voices, images, videos, or even text made by AI that look and sound like a real person. Nearly 5% of fraud attempts in 2024 involved deepfake elements, up from 0.1% in 2022.
- A video call or voice call is no longer proof of who you are talking to. In one 2024 case, a deepfaked CFO and senior leaders on a video call convinced an employee to make 15 transfers totaling about $25 million.
- The defense is zero trust: never trust, always verify — through a second channel, not the same call or message.

*Adapted from [Citi's scam alert page](https://www.citi.com/scam-alert), the U.S. Postal Inspection Service's 2026 holiday scams flyer ([uspis.gov/holiday-scams-2026](https://www.uspis.gov/holiday-scams-2026)), and the Citi Institute report AI Deepfakes: When Seeing and Hearing Can't be Trusted (2025).*

## License

MIT — see `LICENSE`.
