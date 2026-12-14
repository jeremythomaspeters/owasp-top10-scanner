# Sample scan: Devvit

A real-world scan of [reddit/devvit](https://github.com/reddit/devvit)
(cloned 2026-12-13), run with:

```bash
git clone https://github.com/reddit/devvit.git
python3 scanner.py devvit
```

Devvit is Reddit's developer platform (TypeScript) — the SDK, CLI, and
docs for building Reddit apps. It is the current, maintained Reddit
codebase: the old `reddit/reddit` repo is archived and years out of date.

## Result

**5 findings: A04: 2, A05: 3 — zero confirmed vulnerabilities.**

The first run of this scan reported 9 findings. Triage earned the scanner
two fixes, which cut the noise to 5:

- `.spec.ts` test files are now skipped (Jest/Vitest convention) — that
  removed two test-fixture "secrets" (`'refreshToken_test'`,
  `'accessToken_test'`).
- `exec()` method definitions are now skipped (`async exec(): ...` in the
  Redis client is Redis's EXEC command for a queued transaction, not code
  execution) — that removed two more.
- Fixing the definition skip first broke multi-line `exec()` calls, so the
  skip was reworked to match definitions by their position at the start of
  a line. The `init.ts` call below is caught again because of that fix.

## Findings and triage

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A04 CRITICAL — Hardcoded secret | `packages/cli/src/constants/Environment.ts:19` — `export const DEVVIT_AUTH_TOKEN = 'DEVVIT_AUTH_TOKEN';` | False positive. The *name* of an environment variable, not a token. |
| 2 | A05 HIGH — `exec()` | `packages/cli/src/commands/init.ts:516` — `await exec(\`npm i --loglevel=error --no-fund\`, ...)` | Acceptable. The CLI running a hardcoded `npm install` while scaffolding a new project. |
| 3 | A05 HIGH — `exec()` | `packages/cli/src/commands/publish.ts:529` — `exec(checkImportCommand, ...)` | Acceptable. A hardcoded import check run before publishing. |
| 4 | A05 HIGH — `exec()` | `packages/cli/src/commands/upload.ts:332` — `exec(checkImportCommand, ...)` | Acceptable. Same as above. |
| 5 | A04 MEDIUM — Plain HTTP URL | `packages/web-view-scripts/tools/wvs.html:17` — `<a href="http://localhost:1234/tools/wvs.html">` | Acceptable. A localhost link on a developer-tools page; it never leaves the machine. |

## Takeaway

A scanner's job is not to find 5 vulnerabilities — it is to narrow a
large, mature codebase down to a handful of lines worth a human reading.
Every finding above was read in context before being labelled. Nothing
here was reported to Reddit: there is nothing to report.
