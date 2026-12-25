# Sample scan: OpenAI openai-python

A real-world scan of [openai/openai-python](https://github.com/openai/openai-python)
(shallow-cloned 2026-12-25, commit
`feea9da036222246eecef6fcdd8778c57734be6b` — "feat(api): support organization
profiles and policy settings (#4551)"), run with:

```bash
git clone --depth 1 https://github.com/openai/openai-python.git
python3 scanner.py openai-python
python3 scanner.py --json --include-tests openai-python
```

openai-python is the official OpenAI Python SDK: a caller-owned client
library, mostly generated from the OpenAPI schema, with handwritten
transport, authentication, webhook-verification, and provider code. The
repo even ships its own threat model,
[`docs/architecture/security-model.md`](https://github.com/openai/openai-python/blob/main/docs/architecture/security-model.md),
written as the canonical model for Codex Security scans of the SDK —
OpenAI already runs AI-assisted security scans on this repo, which is
relevant to the scanner's own next step (see the takeaway).

## Result

**41 findings on the default scan: A02: 3, A04: 33, A05: 3, A09: 2 — zero
confirmed vulnerabilities.** With `--include-tests` the total is **1,100
findings: A02: 3, A04: 1,078, A05: 15, A08: 2, A09: 2 — still zero
confirmed vulnerabilities.** The verdicts on the default scan break down
as **35 false positives and 6 acceptable by design**; the extra
1,059 test findings are all test/fixture code, broken down by class
below.

Default scan, read in context:

- **The 13 "secrets" are all placeholder values** in `examples/` and
  `scripts/fixtures/` — the values literally say `synthetic-key`,
  `test-only`, `local-rehearsal`, `synthetic-local-reader`,
  `synthetic-key-not-a-credential`, `synthetic`, `synthetic-unused`,
  `bearer-token`, and `fixture-session-token`. (Values are withheld here
  the same way the scanner redacts them; none of them is a real
  credential.)
- **The SQL injection is not injectable**: `db.execute(f"PRAGMA
  busy_timeout = {int(remaining * 1000)}")` in
  `examples/embedding_queue.py` casts the value with `int()` before it
  reaches the query.
- **The two innerHTML findings are a test fixture page**
  (`examples/browser-use-demo/fixture.html`) rendering fixture data
  (`task.kind`), not user data in shipped code.
- **The plain-HTTP findings split three ways**: `.invalid` fixture URLs
  (`http://reader.invalid`, `http://fixture.invalid`) that can never
  resolve and docstring examples (`http://example.com`) are false
  positives; `http://127.0.0.1` for a local demo server is loopback;
  and the two in `src/openai/auth/_workload.py` are cloud metadata
  endpoints — Azure IMDS (`http://169.254.169.254/...`) and the GCP
  metadata server (`http://metadata.google.internal/...`) — which are
  HTTP-only by design and link-local, so HTTPS is not offered and the
  address is not routable.
- **The A02 findings are the only ones that are not false positives —
  and they are not vulnerabilities either.** `requires-python` is
  `>= 3.10`, and Python 3.10 reached end of life on 2026-10-01, so the
  SDK's supported floor no longer gets security fixes; CI still tests
  3.9 (which the package does not even support) and 3.10. A hygiene
  note, worth a line in the repo's own issue tracker, not a finding to
  report as a vulnerability.
- **The A09 findings** are `except AuthenticationError` /
  `except PermissionDeniedError` without logging in the example script
  `examples/check_job_access.py` — example code, where no central
  logging infrastructure is expected.

The near-misses say this is a genuine clean result, not a coverage
miss: `eval(`, `exec(`, `pickle.loads`, `subprocess`, and `os.system`
do not appear anywhere under `src/openai/`, there is no
`verify=False` / `CERT_NONE` TLS bypass, no SQL and no SSRF-shaped
HTTP client call in the shipped code. The one place a hardcoded
credential pattern could have mattered — the SDK's auth code — holds
no credential at all: keys come from the caller or the environment.

`--include-tests` adds 1,059 more, all in test or example-test code
(1,056 under `tests/`, 3 under `examples/`): 808 more placeholder
`api_key="..."` values in test client constructions (conftest and
per-test clients use values like `"My API Key"`), 237 more loopback
base URLs (`http://127.0.0.1:4010`, the Prism mock-server default),
12 `exec()` calls executing hardcoded test-module source in
`tests/lib/beta/agents/test_tools.py` and `test_lazy_imports.py`
(pydantic model definitions built in a test-constructed module, not
user input), and 2 `pickle.loads(pickle.dumps(...))` round-trip
assertions in `test_lazy_imports.py`. None of it is a vulnerability.

## Findings and triage

Default scan (41 — every one listed):

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A04 CRITICAL — Hardcoded secret or password | `examples/background_discounted.py:160` — `api_key="synthetic-key",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 2 | A04 CRITICAL — Hardcoded secret or password | `examples/browser-use-demo/exercise.py:150` — `app.api_key = "test-only"` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 3 | A04 CRITICAL — Hardcoded secret or password | `examples/browser-use-demo/runner.py:822` — `api_key="local-rehearsal" if self.mode == "rehearsal" else self.app.api_key,` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 4 | A04 CRITICAL — Hardcoded secret or password | `examples/browser/exercise_read_only.py:183` — `api_key="synthetic-local-reader",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 5 | A04 CRITICAL — Hardcoded secret or password | `examples/embedding_queue.py:1265` — `api_key="synthetic-key",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 6 | A04 CRITICAL — Hardcoded secret or password | `examples/flex_queue.py:292` — `api_key="synthetic-key-not-a-credential",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 7 | A04 CRITICAL — Hardcoded secret or password | `examples/operation_outcomes.py:136` — `api_key="synthetic-key",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 8 | A04 CRITICAL — Hardcoded secret or password | `examples/responses_queue.py:341` — `api_key="synthetic",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 9 | A04 CRITICAL — Hardcoded secret or password | `examples/retries.py:33` — `api_key="synthetic-key",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 10 | A04 CRITICAL — Hardcoded secret or password | `scripts/fixtures/computer_use_smoke.py:130` — `api_key="synthetic-unused",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 11 | A04 CRITICAL — Hardcoded secret or password | `scripts/fixtures/computer_use_smoke.py:144` — `api_key="synthetic-unused",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 12 | A04 CRITICAL — Hardcoded secret or password | `scripts/utils/validate-bedrock-wheel.py:52` — `provider=bedrock(endpoint=endpoint, region="us-east-1", api_key="bearer-token"),` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 13 | A04 CRITICAL — Hardcoded secret or password | `scripts/utils/validate-bedrock-wheel.py:71` — `session_token="fixture-session-token",` | False positive. Placeholder value in example or fixture code — the value literally says synthetic, test-only, local-rehearsal, or fixture, not a credential. |
| 14 | A05 HIGH — Possible SQL injection via string formatting | `examples/embedding_queue.py:461` — `db.execute(f"PRAGMA busy_timeout = {int(remaining * 1000)}")` | False positive. The interpolated value is cast with `int()` before it reaches the query, so no injection is possible. |
| 15 | A05 MEDIUM — Raw HTML injection (innerHTML / dangerouslySetInnerHTML) | `examples/browser-use-demo/fixture.html:150` — `title.innerHTML = '<div class="overline">${task.kind === 'support' ? 'Customer operations' : task.kind === 'invoices'...` | False positive. A test fixture page rendering fixture data (`task.kind`), not user data in shipped code. |
| 16 | A05 MEDIUM — Raw HTML injection (innerHTML / dangerouslySetInnerHTML) | `examples/browser-use-demo/fixture.html:163` — `card.innerHTML =` | False positive. A test fixture page rendering fixture data (`task.kind`), not user data in shipped code. |
| 17 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser-use-demo/server.py:396` — `f"http://127.0.0.1:{server.server_port}",` | Acceptable. A loopback URL for a local demo server — traffic never leaves the machine. |
| 18 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:52` — `ResponseFunctionToolCall(**call("navigate", {"tab_id": None, "url": "http://reader.invalid/hours"}))` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 19 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:64` — `boundary = "/" + "a" * (16_384 - len("http://reader.invalid/".encode()))` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 20 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:73` — `("http://reader.invalid/group%20hours", "11:15 to 19:00"),` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 21 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:74` — `("http://reader.invalid/%E5%9C%B0%E5%9B%B3", "North gate"),` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 22 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:75` — `("http://reader.invalid/guide!v2%20today", "Current guide"),` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 23 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:104` — `destination = "http://reader.invalid" + boundary` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 24 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:109` — `assert next_page["state"]["tabs"][0]["url"] == "http://reader.invalid"` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 25 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:151` — `assert f"http://reader.invalid{target}" in payload(body["input"][-1])["result"]` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 26 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:152` — `output = [call("navigate", {"tab_id": None, "url": f"http://reader.invalid{target}"}, f"go-{step}")]` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 27 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:218` — `ResponseFunctionToolCall(**call("navigate", {"tab_id": None, "url": "http://reader.invalid/hours"}))` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 28 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/exercise_read_only.py:233` — `assert "http://reader.invalid/xxx" not in text, "Never expose a partial URL as a destination"` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 29 | A04 MEDIUM — Plain HTTP URL in code | `examples/browser/read_only.py:32` — `HOME = "http://reader.invalid/"` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 30 | A04 MEDIUM — Plain HTTP URL in code | `examples/check_job_inputs.py:336` — `["http:// or https:// without credentials", "data:image/...;base64, with standard Base64 padding"],` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 31 | A04 MEDIUM — Plain HTTP URL in code | `scripts/fixtures/computer_use_smoke.py:131` — `base_url="http://fixture.invalid/v1",` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 32 | A04 MEDIUM — Plain HTTP URL in code | `scripts/fixtures/computer_use_smoke.py:145` — `base_url="http://fixture.invalid/v1",` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 33 | A04 MEDIUM — Plain HTTP URL in code | `src/openai/_client.py:163` — `'http://' or 'https://' scheme. For example: 'http://example.com' becomes` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 34 | A04 MEDIUM — Plain HTTP URL in code | `src/openai/_client.py:706` — `'http://' or 'https://' scheme. For example: 'http://example.com' becomes` | False positive. A `.invalid` fixture URL that can never resolve, a docstring example (`http://example.com`), or a string describing allowed URL schemes — test data or documentation, not a real address. |
| 35 | A04 MEDIUM — Plain HTTP URL in code | `src/openai/auth/_workload.py:130` — `url = "http://169.254.169.254/metadata/identity/oauth2/token"` | Acceptable. A cloud metadata endpoint (Azure IMDS / GCP metadata server). These are HTTP-only by design and link-local — HTTPS is not offered and the address is not routable. |
| 36 | A04 MEDIUM — Plain HTTP URL in code | `src/openai/auth/_workload.py:183` — `url = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"` | Acceptable. A cloud metadata endpoint (Azure IMDS / GCP metadata server). These are HTTP-only by design and link-local — HTTPS is not offered and the address is not routable. |
| 37 | A02 LOW — Workflow tests end-of-life Python | `.github/workflows/ci.yml:135` — `python-version: '3.9'` | Acceptable. A hygiene note, not a vulnerability: the package still supports Python 3.10, which reached end of life on 2026-10-01, and CI still tests 3.9 (which the package does not even support) and 3.10. |
| 38 | A02 LOW — Workflow tests end-of-life Python | `.github/workflows/ci.yml:166` — `python-version: '3.10'` | Acceptable. A hygiene note, not a vulnerability: the package still supports Python 3.10, which reached end of life on 2026-10-01, and CI still tests 3.9 (which the package does not even support) and 3.10. |
| 39 | A09 LOW — Authentication failure handled without logging | `examples/check_job_access.py:89` — `except AuthenticationError:` | False positive. An example script catching an auth error without central logging — example code, where no logging infrastructure is expected. |
| 40 | A09 LOW — Authentication failure handled without logging | `examples/check_job_access.py:91` — `except PermissionDeniedError:` | False positive. An example script catching an auth error without central logging — example code, where no logging infrastructure is expected. |
| 41 | A02 LOW — Requires-Python allows end-of-life Python | `pyproject.toml:19` — `` | Acceptable. A hygiene note, not a vulnerability: the package still supports Python 3.10, which reached end of life on 2026-10-01, and CI still tests 3.9 (which the package does not even support) and 3.10. |

`--include-tests` extras (1,059 — summarized by class, not listed line
by line; every one is test or fixture code):

| Class | Count | What it is |
|-------|-------|------------|
| A04 CRITICAL — Hardcoded secret or password | 808 | Placeholder `api_key="..."` values in test client constructions (`tests/conftest.py`, per-test `OpenAI(api_key=...)` clients). False positives. |
| A04 MEDIUM — Plain HTTP URL in code | 237 | Loopback base URLs, almost all `http://127.0.0.1:4010` (Prism mock-server default) in the generated API-resource tests. Acceptable. |
| A05 HIGH — Code injection via `exec(` | 12 | `exec()` of hardcoded test-module source strings in `tests/lib/beta/agents/test_tools.py` and `test_lazy_imports.py` (pydantic models built in a test-constructed module). False positives — no user input reaches them. |
| A08 HIGH — Unsafe deserialization | 2 | `pickle.loads(pickle.dumps(...))` round-trip assertions in `test_lazy_imports.py`, testing that lazy objects survive pickling. False positives. |

## Scanner notes

Fixable noise patterns and gaps that came out of this scan (not fixed
here — flagged for Jeremy):

- **Placeholder secret values are the biggest noise class.** Every
  "secret" in this scan says synthetic, test-only, fake, or fixture in
  the value itself. Skipping values that match
  `synthetic|test-only|fake|fixture|example|placeholder` would cut
  this class to near zero — and would have removed 821 of the 1,100
  findings here outright.
- **The generic plain-HTTP check has no localhost / `.invalid` /
  metadata skip.** The JSON check skips `localhost` / `127.0.0.1`;
  the code check does not, and neither skips `.invalid` fixture
  domains or the link-local metadata endpoints (`169.254.169.254`,
  `metadata.google.internal`).
- **The A02 end-of-life check is the only class here that is not a
  false positive — and it is a note, not a vuln.** That is exactly the
  gap an AI triage pass would close: a model reading the finding with
  its surrounding code would dismiss the synthetic keys and fixture
  URLs in seconds and leave the EOL-Python note as the one thing
  worth a human reading. See the takeaway.

**Verification note:** the scanner was run read-only over the clone
with the local working copy of `scanner.py` (verified identical to
`main`, commit `9bd80e37`): no code from the repo was built, executed,
or imported — only read as text. The scan JSONs are
`/tmp/openai-scan.json` (41 findings) and
`/tmp/openai-scan-tests.json` (1,100 findings); every finding in them
appears above exactly once (default scan) or in the class summary
(test extras).

## Takeaway

openai-python scans like a project that is already heavily reviewed:
the only credential-shaped strings in the whole repo are labeled
synthetic in the value itself, the only HTTP URLs are fixtures,
loopback, or metadata endpoints, and the shipped code has no `eval`,
`exec`, pickle, subprocess, or TLS bypass anywhere. The one real
observation is that the SDK still supports end-of-life Python 3.10.
Nothing here was reported to OpenAI: there is nothing to report — and
per this project's rule, sample-scan findings are never reported to
the project anyway.

The scan also makes the case for the scanner's next step. All 41
default findings took a human read each, and 35 of them were
dismissible on sight ("synthetic-key", "reader.invalid"). An optional
AI triage pass — the scanner's regex findings plus surrounding code,
judged by a model with the user's own key — would do that dismissing
automatically and leave the EOL-Python note as the one thing worth
reading. That is the concrete form of "add some AI to it".
