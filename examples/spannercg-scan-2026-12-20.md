# Sample scan: SpannerCG

A real-world scan of [cloudspannerecosystem/spannercg](https://github.com/cloudspannerecosystem/spannercg)
(shallow-cloned 2026-12-20, commit
`b4f30132ff1c80596efc96154861bfd3c344b17d`), run with:

```bash
git clone --depth 1 https://github.com/cloudspannerecosystem/spannercg.git
python3 scanner.py --json spannercg
```

SpannerCG is a code graph for AI coding agents, backed by Google Cloud
Spanner: a platform team indexes each repo once and publishes the graph to
a shared Spanner instance, and every engineer's agent reads that graph to
answer questions with exact source, call paths, and blast radius. The repo
is mostly TypeScript (455 `.ts` files of 652 total), plus a local
operator dashboard (`src/portal/`), an MCP server (`src/mcp/`), and a
CLI. **The scanner covers TS/JS, HTML, CSS, JSON, and the GitHub Actions
workflows.** The repo also contains Rust, C, Scala, Dart, Terraform, SQL,
and shell files (mostly fixtures and examples) that the scanner does not
check, and this report makes no claim about them.

## Result

**37 findings: A04: 6, A05: 20, A08: 11 — zero confirmed vulnerabilities.**

All 37 were read in context. The 6 A04 findings are false positives — a
comment containing the word "token" next to a quoted example string, and
`http://127.0.0.1` used only as a dummy base for parsing request URLs.
The 20 A05 findings are false positives or safe in context: the two HIGH
ones are a TypeScript type declaration and a comment containing the word
"exec", and the 18 `innerHTML` uses in the local dashboard either insert
static strings, clear an element, or build HTML through the `escHtml`
escaper (every token escaped). The 11 A08 findings are all first-party
GitHub actions pinned to major-version tags (`@v4`) — standard practice;
there is no `pull_request_target` anywhere in the workflows.

## Findings and triage

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A04 CRITICAL — Hardcoded secret or password | `src/search/query-utils.ts:370` — `// Exact match on a query token: "CacheBuilder build" and node name is "build"` | False positive. The check matched the word "token" followed by a quoted string — but "token" here is a search query token, and the quoted text is an example query in a comment, not a credential. |
| 2 | A05 HIGH — Dynamic code execution (eval / exec) | `src/bin/node-version-check.ts:133` — `DatabaseSync: new (location: string) => { exec(sql: string): void; close(): void };` | False positive. A TypeScript type declaration for `node:sqlite`'s `DatabaseSync`; the only actual `exec` call passes a hardcoded `'CREATE VIRTUAL TABLE __fts5_probe USING fts5(x)'` string against an in-memory database. No dynamic execution of untrusted input. |
| 3 | A05 HIGH — Dynamic code execution (eval / exec) | `src/mcp/tools.ts:4381` — `// build (Session, true-spined) + validators-exec (Request) + validate` | False positive. The word "exec" appears inside a comment ("validators-exec" is a symbol name); no code executes anything. |
| 4 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/ci.yml:32` — `uses: actions/checkout@v4` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 5 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/ci.yml:35` — `uses: actions/setup-node@v4` | Acceptable. Same as #4. |
| 6 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/ci.yml:59` — `uses: actions/checkout@v4` | Acceptable. Same as #4. |
| 7 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/ci.yml:62` — `uses: actions/setup-node@v4` | Acceptable. Same as #4. |
| 8 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/ci.yml:99` — `uses: actions/upload-artifact@v4` | Acceptable. Same as #4. |
| 9 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/nightly-omni.yml:28` — `uses: actions/checkout@v4` | Acceptable. Same as #4. |
| 10 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/nightly-omni.yml:31` — `uses: actions/setup-node@v4` | Acceptable. Same as #4. |
| 11 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/nightly-omni.yml:68` — `uses: actions/upload-artifact@v4` | Acceptable. Same as #4. |
| 12 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/nightly-omni.yml:88` — `uses: actions/checkout@v4` | Acceptable. Same as #4. |
| 13 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/nightly-omni.yml:91` — `uses: actions/setup-node@v4` | Acceptable. Same as #4. |
| 14 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/nightly-omni.yml:130` — `uses: actions/upload-artifact@v4` | Acceptable. Same as #4. |
| 15 | A04 MEDIUM — Plain HTTP URL | `src/portal/dashboard.ts:102` — `const url = new URL(req.url ?? '/', 'http://127.0.0.1');` | False positive. The loopback address is only a dummy base so the incoming request's own URL can be parsed with `new URL()`; nothing is fetched from it. Same class as Mastodon's `"http://./"` finding. |
| 16 | A04 MEDIUM — Plain HTTP URL | `src/portal/dashboard.ts:115` — `const rawOffset = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('offset');` | False positive. Same loopback parse base as #15. |
| 17 | A04 MEDIUM — Plain HTTP URL | `src/portal/dashboard.ts:130` — `const url = new URL(req.url ?? '/', 'http://127.0.0.1');` | False positive. Same loopback parse base as #15. |
| 18 | A04 MEDIUM — Plain HTTP URL | `src/portal/dashboard.ts:157` — `const url = new URL(req.url ?? '/', 'http://127.0.0.1');` | False positive. Same loopback parse base as #15. |
| 19 | A04 MEDIUM — Plain HTTP URL | `src/portal/dashboard.ts:173` — `const repo = (new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('repo') ?? '').trim();` | False positive. Same loopback parse base as #15. |
| 20 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:507` — `ac.innerHTML=h; ac.hidden=false;` | Acceptable. `h` is built with `escHtml()` on the suggestion name and kinds; the count is a number. |
| 21 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:654` — `G=null; xgw.innerHTML='';` | Acceptable. Clears the element with an empty string. |
| 22 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:655` — `o.innerHTML='';` | Acceptable. Clears the element with an empty string. |
| 23 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:663` — `o.innerHTML=filesHtml(j.files,j.symbol);` | Acceptable. `filesHtml` escapes paths with `escHtml`, and code lines go through `lineHtml`, which escapes every token via `escHtml`. |
| 24 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:666` — `o.innerHTML='<div class="muted cs-none">Stored source is not enabled…'` | Acceptable. Static string literal. |
| 25 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:668` — `o.innerHTML='<div class="muted cs-none">No occurrences found…'` | Acceptable. Static string literals only. |
| 26 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:688` — `mbody.innerHTML='';` | Acceptable. Clears the element with an empty string. |
| 27 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:694` — `mbody.innerHTML='<div class="muted cs-none">loading…</div>';` | Acceptable. Static string literal. |
| 28 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:699` — `mbody.innerHTML='<div class="muted cs-none">'+escHtml(j.error||'…')+'</div>';` | Acceptable. Error text escaped before insertion. |
| 29 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:712` — `mbody.innerHTML=rows;` | Acceptable. `rows` is built from `lineHtml` (every token escaped) plus line numbers and static markup. |
| 30 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:714` — `mbody.innerHTML='<div class="muted cs-none">failed: '+escHtml(String(e))+'</div>';` | Acceptable. Exception text escaped. |
| 31 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:790` — `xgw.innerHTML='<div class="muted cs-none">building graph…</div>';` | Acceptable. Static string literal. |
| 32 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:794` — `xgw.innerHTML='<div class="muted cs-none">'+escHtml(j.error)+'</div>';` | Acceptable. Error text escaped. |
| 33 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:816` — `xgw.innerHTML='<div class="muted cs-none">graph failed: '+escHtml(String(e))+'</div>';` | Acceptable. Exception text escaped. |
| 34 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:868` — `xgw.innerHTML=s;` | Acceptable. `s` is an SVG string; every interpolated value is `escHtml`'d (node ids, names, FQNs, paths) and the rest are numbers. The data comes from the operator's own Spanner instance over their own indexed repos — a local dashboard, not attacker-controlled input. One caveat, noted not flagged: `escHtml` escapes `&<>` but not quotes, so a node id containing `"` could break out of a `data-id` attribute; in this local-dashboard context the values are repo symbol ids from the operator's own graph. |
| 35 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:896` — `gmenu.innerHTML='<button type="button" data-act="exp"…'` | Acceptable. Only the `done` boolean varies the output; all text is static. |
| 36 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:923` — `gtip.innerHTML='<div class="cs-gtip-h">'+escHtml(nd.path)+'</div>'+rows;` | Acceptable. Path escaped; `rows` comes from `lineHtml` (fully escaped). |
| 37 | A05 MEDIUM — `innerHTML` | `src/portal/render.ts:925` — `gtip.innerHTML='<div class="cs-gtip-h">'+escHtml(nd.path)+'</div><div class="muted">click to open the file</div>';` | Acceptable. Path escaped, rest static. |

## Scanner notes

Fixable noise patterns that came out of this scan (not fixed here —
flagged for Jeremy):

- **The word "token" in comments.** Finding #1 fired because the
  hardcoded-secret check matched `token:` followed by a quoted string in
  a comment about search query tokens. Skipping comment lines for that
  check would cut this.
- **The word "exec" in comments and type declarations.** Findings #2 and
  #3 fired on `exec` appearing in a TypeScript method signature
  (`exec(sql: string): void`) and in a comment ("validators-exec"). The
  check can't tell a declaration or a comment from a call. Skipping
  comment lines and type-declaration contexts would cut this.
- **Unpinned first-party actions.** All 11 A08 findings are
  `actions/checkout`, `actions/setup-node`, or
  `actions/upload-artifact` at `@v4` major-version tags. Treating
  major-version tags of GitHub-owned actions as acceptable (or
  downgrading them) would cut this noise; the SHA rule matters most for
  third-party actions.
- **Loopback URL-parse bases.** Findings #15–19 are `new URL(req.url,
  'http://127.0.0.1')` — a dummy base for parsing, never fetched. The
  same placeholder-base class as Mastodon's `"http://./"` finding; a
  skip for loopback/placeholder bases used only for parsing would cut
  this.

**Verification note:** unlike the Mastodon run this morning, the
workspace copy of `scanner.py` matched the repo HEAD blob before
scanning (local `77fc9370…` = remote blob `77fc9370…`, repo HEAD
`537a3517`), so no stale-copy redo was needed. The scanner compiled
clean and the example fixtures behaved (vulnerable.py flags findings,
vulnerable.js flags 1, secure.py and secure.rb clean).

## Takeaway

A scanner's job is not to find 37 vulnerabilities — it is to narrow a
large codebase down to a handful of lines worth a human reading. Every
finding above was read in context before being labelled. Nothing here
was reported to SpannerCG: there is nothing to report — and per this
project's rule, sample-scan findings are never reported to the project
anyway.
