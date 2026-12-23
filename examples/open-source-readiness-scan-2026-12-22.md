# Sample scan: Citi open-source-readiness

A real-world scan of [citi/open-source-readiness](https://github.com/citi/open-source-readiness)
(shallow-cloned 2026-12-22, commit
`1ff35cea876732ee5c1a911efe42d64c0823f355`), run with:

```bash
git clone --depth 1 https://github.com/citi/open-source-readiness.git
python3 scanner.py --json open-source-readiness
```

open-source-readiness is Citi's open-source readiness body of knowledge
(a FINOS project): a Docusaurus documentation site covering open-source
strategy, InnerSource, and the OSPO maturity model. **The repo is mostly
docs, not code** — 587 files, of which 156 are Markdown, plus images
(136 PNG, 112 JPG, 28 JPEG, 16 WebP), fonts (27 WOFF2, 27 WOFF), and
Docusaurus config. The scannable code is small: 17 JavaScript files
(mostly Docusaurus theme components under `website/src/`, plus
`website/docusaurus.config.js`), 13 CSS files, 4 JSON files, and 20 YAML
`_category_.yaml` files. There is no GitHub Actions workflow directory,
no Python/Ruby/PHP/Go code, and no test suite. This report makes no claim
about the docs content itself — only about the code the scanner reads.

## Result

**1 finding: A04: 1 — zero confirmed vulnerabilities.**

The single finding was read in context and is a false positive: the
flagged line does exactly what the scanner's recommendation asks for —
it reads the secret from an environment variable.

## Findings and triage

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A04 CRITICAL — Hardcoded secret or password | `website/docusaurus.config.js:46` — `"apiKey": process.env.ALGOLIA_API_KEY ? process.env.ALGOLIA_API_KEY : "none",` | False positive. The API key is not hardcoded: it comes from `process.env.ALGOLIA_API_KEY`, and the fallback is the literal string `"none"` — a placeholder, not a real key. The `appId` on the line above (`"LOYCC7X3U6"`) is an Algolia application ID, a public identifier, not a secret. |

## Spot-checks

The near-zero count is a genuine clean result for this codebase, not a
coverage miss — the patterns the checks look for mostly do not exist
here, and a direct search confirms the scanner was not blind to them:

- No `dangerouslySetInnerHTML` or `innerHTML` anywhere in the site's
  JavaScript — the Docusaurus theme components build their markup with
  JSX, not raw HTML injection.
- No `eval(`, `new Function(`, or `document.write` in any JavaScript file.
- No plain-HTTP URLs in the site's JS, CSS, or JSON (only `https://`
  links; the `http://www.w3.org` namespace URIs in XML/CSS are
  identifiers, not fetched URLs).
- No GitHub Actions workflows exist to check for unpinned actions or
  `pull_request_target`.
- The `package.json` and `docusaurus.config.js` carry no other
  credentials: the Algolia `apiKey` is the only secret-shaped value,
  and it is environment-driven (see finding #1).

## Scanner notes

One fixable noise pattern came out of this scan (not fixed here —
flagged for Jeremy):

- **The hardcoded-secret check fires on an env-var fallback.** The
  check sees `apiKey` next to a string literal and flags it, even
  though the literal is the `"none"` fallback of a
  `process.env.X ? process.env.X : "none"` ternary — i.e. the code is
  already doing the recommended thing. Skipping the literal when it is
  the fallback branch of an env-var ternary (or when the literal is a
  known placeholder like `"none"`) would cut this false positive.

**Verification note:** the workspace copy of `scanner.py` matched the
repo HEAD blob before scanning (local `7395e969…` = remote blob
`7395e969…`, repo HEAD `870f0bb2`), so no stale-copy redo was needed.
The scanner was run read-only over the clone: no code from the repo was
built, executed, or imported — only read as text. The JSON output
(`/tmp/open-source-readiness-scan.json`) contains exactly 1 finding,
and this report lists it exactly once.

## Takeaway

A docs site with a thin Docusaurus shell has a small attack surface, and
this one came back clean: the only flagged line is the textbook-correct
way to wire an Algolia search key. Nothing here was reported to Citi:
there is nothing to report — and per this project's rule, sample-scan
findings are never reported to the project anyway.
