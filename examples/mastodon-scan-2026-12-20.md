# Sample scan: Mastodon

A real-world scan of [mastodon/mastodon](https://github.com/mastodon/mastodon)
(shallow-cloned 2026-12-20, commit
`404178eb7d9a31ea55464c1811dff2eb26fcafe5`), run with:

```bash
git clone --depth 1 https://github.com/mastodon/mastodon.git
python3 scanner.py --json mastodon
```

Mastodon is the federated social network — a Ruby on Rails backend with a
TypeScript/React frontend. **The scanner does not check Ruby**, so this scan
only covers the JS/TS frontend, the Node streaming server, JSON configs, and
the GitHub Actions workflows. The bulk of Mastodon's security-critical code
(the Ruby backend) was not scanned, and this report makes no claim about it.

## Result

**19 findings: A04: 5, A05: 14 — zero confirmed vulnerabilities.**

All 19 were read in context. The 5 A04 findings are false positives — plain
`http://` strings that are identifiers or placeholders, never fetched over
the network. The 14 A05 findings are all `innerHTML` /
`dangerouslySetInnerHTML` uses that are safe in context: admin-authored
content from the instance's own API, server-sanitized status HTML parsed in
detached elements, or an element's own HTML round-tripped through itself.
The current scanner's A08 workflow checks (`pull_request_target`, unpinned
actions, publish tokens) also ran over Mastodon's `.github/workflows` and
found nothing.

## Findings and triage

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A05 MEDIUM — `innerHTML` | `app/javascript/entrypoints/public.tsx:598` — `hint.innerHTML = \`${hintText.slice(0, MAX_RULE_HINT_LENGTH - 1).trim()}…\`;` | Acceptable. Round-trips the element's own server-rendered hint HTML (admin-authored instance rules) to truncate it; no new data introduced. |
| 2 | A05 MEDIUM — `innerHTML` | `app/javascript/entrypoints/public.tsx:609` — `hint.innerHTML = fullHint;` | Acceptable. Restores the same hint stored in the element's own data attribute. |
| 3 | A05 MEDIUM — `innerHTML` | `app/javascript/mastodon/actions/importer/normalizer.js:25` — `wrapper.innerHTML = text;` | Acceptable. Parses server-sanitized status HTML in a detached `<div>` to strip a `.quote-inline` element; scripts set via `innerHTML` don't execute, and the HTML was sanitized server-side before reaching the API. |
| 4 | A05 MEDIUM — `innerHTML` | `app/javascript/mastodon/actions/importer/statuses.ts:182` — `wrapper.innerHTML = text;` | Acceptable. Same `stripQuoteFallback` pattern as #3. |
| 5 | A05 MEDIUM — `innerHTML` | `app/javascript/mastodon/components/status/hashtag_utils.ts:94` — `template.innerHTML = statusContent.trim();` | Acceptable. Parses server-sanitized status HTML in a detached `<template>` only to query hashtag links; the template is never inserted into the document. |
| 6 | A05 MEDIUM — `dangerouslySetInnerHTML` | `app/javascript/mastodon/features/about/index.jsx:142` — `{{ __html: extendedDescription.item?.content }}` | Acceptable. The instance's extended description, written by the instance admin and served by the instance's own API — not user-controlled content. |
| 7 | A05 MEDIUM — `dangerouslySetInnerHTML` | `app/javascript/mastodon/features/closed_registrations_modal/index.jsx:28` — `{{ __html: this.props.message }}` | Acceptable. The closed-registrations message, set by the instance admin in server settings and served by the instance's own API. |
| 8 | A05 MEDIUM — `dangerouslySetInnerHTML` | `app/javascript/mastodon/features/custom_homepage/about.tsx:60` — `{{ __html: content }}` | Acceptable. Same admin-authored extended description as #6. |
| 9 | A05 MEDIUM — `innerHTML` | `app/javascript/mastodon/features/emoji/render.ts:155` — `element.innerHTML = newChildren.reduce<string>(…)` | Acceptable. Round-trips the element's own HTML, swapping emoji text for `<img>` elements built with `createElement`; string tokens pass through unchanged. |
| 10 | A05 MEDIUM — `dangerouslySetInnerHTML` | `app/javascript/mastodon/features/privacy_policy/index.tsx:84` — `{{ __html: response.content }}` | Acceptable. The instance's privacy policy, written by the instance admin and served by the instance's own API. |
| 11 | A05 MEDIUM — `dangerouslySetInnerHTML` | `app/javascript/mastodon/features/status/components/card.tsx:74` — `dangerouslySetInnerHTML={iframeContent}` | Acceptable. Renders a server-built `<iframe>` — the Ruby `LinkDetailsExtractor` builds it with `content_tag(:iframe, …)` from a player URL; the frontend only rewrites its query params. The safety rests on the server only ever producing an iframe. |
| 12 | A05 MEDIUM — `dangerouslySetInnerHTML` | `app/javascript/mastodon/features/terms_of_service/index.tsx:135` — `{{ __html: response.content }}` | Acceptable. The instance's terms of service, written by the instance admin and served by the instance's own API. |
| 13 | A05 MEDIUM — `innerHTML` | `app/javascript/mastodon/utils/html.ts:8` — `wrapper.innerHTML = html…` | Acceptable. `unescapeHTML` strips all tags with a regex first, then returns only `textContent` from a detached `<div>` — never inserted as HTML. |
| 14 | A05 MEDIUM — `innerHTML` | `app/javascript/mastodon/utils/html.ts:71` — `wrapper.innerHTML = htmlString;` | Acceptable. `htmlStringToComponents` parses into a detached `<template>`, then rebuilds the content as React elements from an allowlist (`config/html-tags.json`); disallowed tags and their children are dropped. |
| 15 | A04 MEDIUM — Plain HTTP URL | `app/javascript/entrypoints/remote_interaction_helper.ts:64` — `'http://ostatus.org/schema/1.0/subscribe',` | False positive. An OStatus link-relation URI used as a lookup key against link relations in a fetched document — an identifier, never fetched as a URL. Same class as the `w3.org` namespace skip the scanner already has. |
| 16 | A04 MEDIUM — Plain HTTP URL | `app/javascript/entrypoints/remote_interaction_helper.ts:81` — `fallback = findLink('http://ostatus.org/schema/1.0/subscribe', data);` | False positive. Same OStatus relation identifier as #15. |
| 17 | A04 MEDIUM — Plain HTTP URL in JSON | `spec/support/schema/nodeinfo_2.0.json:2` — `"$schema": "http://json-schema.org/draft-04/schema#"` | False positive. A JSON Schema identifier; validators don't fetch it. |
| 18 | A04 MEDIUM — Plain HTTP URL in JSON | `spec/support/schema/nodeinfo_2.0.json:3` — `"id": "http://nodeinfo.diaspora.software/ns/schema/2.0#"` | False positive. A namespace identifier, not an address. |
| 19 | A04 MEDIUM — Plain HTTP URL | `streaming/index.js:104` — `const url = new URL(req.url, "http://./");` | False positive. `"http://./"` is a dummy base so a relative request URL can be parsed with `new URL()`; nothing is fetched. |

## Scanner notes

One fixable noise pattern came out of this scan (not fixed here — flagged
for Jeremy):

- **Identifier URIs.** Findings #15, #16, #17, #18 are all schema/namespace
  identifiers (`ostatus.org/schema`, `json-schema.org`, `nodeinfo.diaspora.software`)
  that are never fetched — the same class as the `w3.org` namespace skip the
  scanner already has. Extending that skip to well-known schema/namespace
  hosts (or to JSON `"$schema"` / `"id"` keys) would cut this noise.
  Finding #19 (`new URL(req.url, "http://./")`) is a placeholder base for
  URL parsing, also never fetched.

**Correction during this scan:** the first run used a stale local copy of
`scanner.py` that predated the Dec 16 pushes — it lacked the A08 workflow
checks, the EOL Python checks, and the Dec 16 JSON `readme`/`description`
skip (commit `f89fb10`), and it flagged a 20th finding
(`scalingo.json:30`, a `description` value) that the current scanner
suppresses. The local copy has since been synced to the repo HEAD
(`0c58d42f`, blob `1313df08…`) and the scan re-run: 19 findings, and the
workflows came back clean. If your own checkout is behind, `git pull` in
`~/owasp-top10-scanner`.

## Takeaway

A scanner's job is not to find 19 vulnerabilities — it is to narrow a
large, mature codebase down to a handful of lines worth a human reading.
Every finding above was read in context before being labelled. Nothing
here was reported to Mastodon: there is nothing to report — and per this
project's rule, sample-scan findings are never reported to the project
anyway.
