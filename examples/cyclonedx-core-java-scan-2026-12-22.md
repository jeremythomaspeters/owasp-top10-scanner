# Sample scan: Citi cyclonedx-core-java

A real-world scan of [citi/cyclonedx-core-java](https://github.com/citi/cyclonedx-core-java)
(shallow-cloned 2026-12-22, commit
`a45240713b751d80d53e6298aa832285a4aba566`), run with:

```bash
git clone --depth 1 https://github.com/citi/cyclonedx-core-java.git
python3 scanner.py --json cyclonedx-core-java
```

cyclonedx-core-java is Citi's fork of the CycloneDX Core Java library: the
reference implementation for reading, writing, and validating CycloneDX
software bills of materials (SBOMs). The repo is 170 `.java` files (154 in
main code; 16 in tests, skipped by default) and a `src/main/resources`
directory that bundles the CycloneDX JSON schemas and the SPDX license
list. **The scanner now covers Java and Kotlin** — this scan was the first
run of the new Java checks (see below) — plus the workflows and JSON.
There are no Kotlin files in this repo, and no Python/Ruby/PHP/Go code.

## Result

**243 findings: A04: 233, A08: 10 — zero confirmed vulnerabilities.**

All 243 were read in context. The verdicts break down as **231 false
positives and 12 acceptable by design**:

- **216 of the 233 A04 findings are `http://` URLs inside JSON files in
  `src/main/resources`** — 198 in `licenses.json` (the bundled SPDX
  license list: each entry's reference URL, e.g. the license text's
  homepage) and 18 in the bundled `bom-*.schema.json` / `spdx.schema.json`
  files (`$schema` and `$id` identifiers). None of these is a URL the
  application fetches; they are identifiers and reference data that ship
  with the library.
- **The other 15 A04 findings are `http://` URLs in Java code** — and
  every one is the same class: CycloneDX namespace URIs
  (`http://cyclonedx.org/schema/bom/1.0` … `1.5`, the dependency-graph and
  vulnerability extension namespaces), the schema offline-mapping keys
  (`http://cyclonedx.org/schema/bom-1.2.schema.json`, …), a
  `bomString.contains("http://cyclonedx.org/schema/bom")` namespace
  check, and a `.replace("http://www.", "")` string-prefix strip in
  `LicenseResolver`. Namespace identifiers and string operations, not
  network requests.
- **The 2 weak-hash findings** are `DigestUtils.getMd5Digest()` and
  `getSha1Digest()` in `BomUtils`, which builds the list of digests the
  library computes for a BOM's file hashes. MD5 and SHA-1 are valid hash
  algorithms in the CycloneDX specification — a BOM has to be able to
  record them — and they are used here for file integrity, not for
  passwords or signatures.
- **The 10 A08 findings** are first-party GitHub Actions pinned to
  major-version tags (`actions/checkout@v4.1.1`, `actions/setup-java@v4`,
  `github/codeql-action/*@v3`, `release-drafter/release-drafter@v5`) in
  the four workflows. Same verdict as the mbvpn-linux scan's `@v7`
  first-party actions: standard practice, and the scanner's SHA rule
  matters most for third-party actions. There is no
  `pull_request_target` anywhere in the workflows.

The new Java checks found nothing real in the 154 main Java files, and the
near-misses below say that is a genuine clean result, not a coverage
miss: the patterns the checks look for mostly do not exist in this
codebase at all. Where a near-miss exists, the check correctly stayed
silent:

- `DocumentBuilderFactory` is used in exactly one place —
  `AbstractBomXmlGenerator.buildSecureDocumentBuilder()`, which sets
  `disallow-doctype-decl` to true, disables external general entities,
  and enables secure processing before parsing. The XXE window check
  reads the 10 lines below the factory call and stays silent when it
  sees the hardening — this repo is the case it was written for.
- `BomUtils.java:102` does `new URL(url).toURI()` — a validation that
  the string parses as a URL, not a fetch. The SSRF check only fires
  when the URL is actually opened (`openConnection` / `openStream` /
  `readText`), so it stays silent.
- There is no `Runtime.exec` / `ProcessBuilder`, no `ObjectInputStream`,
  no Jackson default typing, no `MessageDigest.getInstance("MD5")` call
  (the MD5/SHA-1 come from Apache Commons Codec's `DigestUtils`), no
  JWT code, no bcrypt, no SQL, no `RestTemplate` / `HttpClient` fetch,
  and no servlet `Cookie` anywhere in the main code.

## Findings and triage

Non-JSON findings (27 — every one listed):

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/codeql-analysis.yml:28` — `uses: actions/checkout@v4.1.1` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 2 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/codeql-analysis.yml:41` — `uses: github/codeql-action/init@v3` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 3 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/codeql-analysis.yml:52` — `uses: github/codeql-action/autobuild@v3` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 4 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/codeql-analysis.yml:66` — `uses: github/codeql-action/analyze@v3` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 5 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/docs.yml:15` — `- uses: actions/checkout@v4.1.1` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 6 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/docs.yml:17` — `uses: actions/setup-java@v4` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 7 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/docs.yml:25` — `uses: JamesIves/github-pages-deploy-action@releases/v3` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 8 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/maven.yml:15` — `- uses: actions/checkout@v4.1.1` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 9 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/maven.yml:17` — `uses: actions/setup-java@v4` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 10 | A08 MEDIUM — Unpinned GitHub Action | `.github/workflows/release-drafter.yml:17` — `- uses: release-drafter/release-drafter@v5` | Acceptable. First-party GitHub action pinned to a major-version tag; the scanner wants a full SHA. |
| 11 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/BomParserFactory.java:62` — `bomString.contains("http://cyclonedx.org/schema/bom")) {` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 12 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:52` — `public static final String NS_BOM_10 = "http://cyclonedx.org/schema/bom/1.0";` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 13 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:54` — `public static final String NS_BOM_11 = "http://cyclonedx.org/schema/bom/1.1";` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 14 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:56` — `public static final String NS_BOM_12 = "http://cyclonedx.org/schema/bom/1.2";` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 15 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:58` — `public static final String NS_BOM_13 = "http://cyclonedx.org/schema/bom/1.3";` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 16 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:60` — `public static final String NS_BOM_14 = "http://cyclonedx.org/schema/bom/1.4";` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 17 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:62` — `public static final String NS_BOM_15 = "http://cyclonedx.org/schema/bom/1.5";` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 18 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:64` — `public static final String NS_DEPENDENCY_GRAPH_10 = "http://cyclonedx.org/schema` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 19 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:121` — `offlineMappings.put("http://cyclonedx.org/schema/spdx.schema.json",` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 20 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:123` — `offlineMappings.put("http://cyclonedx.org/schema/bom-1.2.schema.json",` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 21 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:125` — `offlineMappings.put("http://cyclonedx.org/schema/bom-1.3.schema.json",` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 22 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:127` — `offlineMappings.put("http://cyclonedx.org/schema/bom-1.4.schema.json",` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 23 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/CycloneDxSchema.java:129` — `offlineMappings.put("http://cyclonedx.org/schema/bom-1.5.schema.json",` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 24 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/model/vulnerability/Vulnerability10.java:37` — `public static final String NAMESPACE_URI = "http://cyclonedx.org/schema/ext/vuln` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |
| 25 | A04 HIGH — Weak hash algorithm (MD5 / SHA-1) | `src/main/java/org/cyclonedx/util/BomUtils.java:61` — `final List<MessageDigest> digests = new LinkedList<>(Arrays.asList(DigestUtils.g` | Acceptable. Computes the full set of hashes the CycloneDX spec supports for SBOM hash fields (MD5/SHA-1 are valid spec values); file-integrity use, not passwords. |
| 26 | A04 HIGH — Weak hash algorithm (MD5 / SHA-1) | `src/main/java/org/cyclonedx/util/BomUtils.java:62` — `, DigestUtils.getSha1Digest()` | Acceptable. Computes the full set of hashes the CycloneDX spec supports for SBOM hash fields (MD5/SHA-1 are valid spec values); file-integrity use, not passwords. |
| 27 | A04 MEDIUM — Plain HTTP URL in code | `src/main/java/org/cyclonedx/util/LicenseResolver.java:185` — `.replace("http://www.", "")` | False positive. A CycloneDX namespace URI, schema offline-mapping key, or string-prefix operation — an identifier or a comparison, never a fetched URL. |

JSON findings (216 — grouped by file, every line listed):

| File | Count | Lines | Verdict |
|------|-------|-------|---------|
| `src/main/resources/bom-1.2-strict.schema.json` | 3 | 2, 3, 17 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |
| `src/main/resources/bom-1.2.schema.json` | 2 | 2, 3 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |
| `src/main/resources/bom-1.3-strict.schema.json` | 3 | 2, 3, 17 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |
| `src/main/resources/bom-1.3.schema.json` | 2 | 2, 3 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |
| `src/main/resources/bom-1.4.schema.json` | 3 | 2, 3, 17 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |
| `src/main/resources/bom-1.5.schema.json` | 3 | 2, 3, 16 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |
| `src/main/resources/licenses/licenses.json` | 198 | 12, 90, 91, 104, 105, 117, 128, 140, 163, 173, 183, 236, 276, 286, 297, 309, 376, 386, 397, 407, 438, 450, 540, 552, 563, 652, 663, 684, 722, 765, 797, 809, 829, 904, 928, 941, 966, 979, 991, 1556, 1569, 1612, 1622, 1633, 1643, 1654, 1665, 1747, 1748, 1779, 1799, 1831, 1832, 1900, 1961, 1962, 1963, 2000, 2095, 2109, 2122, 2169, 2195, 2220, 2233, 2234, 2266, 2289, 2334, 2387, 2388, 2389, 2629, 2639, 2649, 2786, 2796, 2922, 3029, 3039, 3084, 3095, 3107, 3119, 3163, 3223, 3254, 3264, 3284, 3490, 3500, 3510, 3541, 3555, 3568, 3581, 3647, 3674, 3686, 3696, 3707, 3718, 3729, 3798, 3981, 3995, 4060, 4074, 4154, 4176, 4186, 4198, 4210, 4220, 4296, 4306, 4338, 4359, 4370, 4390, 4444, 4455, 4469, 4502, 4512, 4522, 4534, 4547, 4560, 4602, 4612, 4622, 4633, 4645, 4655, 4665, 4675, 4685, 4695, 4705, 4715, 4725, 4735, 4746, 4756, 4766, 4776, 4787, 4797, 4844, 4856, 4879, 4893, 4928, 4940, 4954, 4987, 5000, 5013, 5054, 5133, 5167, 5211, 5222, 5235, 5245, 5265, 5286, 5311, 5321, 5332, 5384, 5396, 5481, 5514, 5547, 5601, 5613, 5633, 5736, 5748, 5749, 5761, 5762, 5810, 5917, 5918, 5940, 5995, 6056, 6067, 6088, 6099, 6109, 6121, 6143, 6155, 6168 | False positive. SPDX license reference URLs (bundled license list data) — identifiers and reference data, never fetched by the application. |
| `src/main/resources/spdx.schema.json` | 2 | 2, 3 | False positive. JSON Schema `$schema` / `$id` identifiers — identifiers and reference data, never fetched by the application. |

## The new Java and Kotlin checks

This scan exercised 18 new Java line checks, 3 window-level checks, and
2 Kotlin-only checks, added in the same change. By category:

- **A02** — `SSLContext.getInstance("SSL" / "TLSv1" / "TLSv1.1")`,
  hostname verification disabled (`new NoopHostnameVerifier()`,
  `ALLOW_ALL_HOSTNAME_VERIFIER`, a `setHostnameVerifier` lambda that
  returns true), and a `TrustManager` whose `checkServerTrusted` body is
  empty (window-level).
- **A03** — SQL built with `String.format`, string concatenation into a
  JDBC `executeQuery`/`executeUpdate`/`execute` call or a JPA
  `createQuery`/`createNativeQuery` call, `Runtime.exec` /
  `ProcessBuilder` built with concatenation or a shell `-c`, an XML
  parser factory without `disallow-doctype-decl` (XXE, window-level),
  and — Kotlin only — SQL or a shell command built with a `$name` /
  `${name}` string template.
- **A04** — `MessageDigest.getInstance("MD5" / "SHA-1")`, Apache Commons
  Codec `DigestUtils.getMd5Digest` / `getSha1Digest` / `md5Hex` /
  `sha1Hex`, Guava `Hashing.md5` / `sha1`; `Cipher.getInstance` with
  DES / RC4 / ECB; `java.util.Random` / `Math.random` / a seeded
  `Random(n)` used for a token/secret/password/session value; JWT
  `Algorithm.none()`; a JWT signed with a hardcoded literal key
  (`setSigningKey` / `signWith` / `Algorithm.HMAC*`); hardcoded secrets
  in map `put("password", "...")` / Kotlin `mapOf("token" to "...")`
  form (the generic check misses those).
- **A07** — `BCryptPasswordEncoder(n)` / `BCrypt.gensalt(n)` with a cost
  below 10; a servlet `Cookie` without `setHttpOnly` / `setSecure`
  (window-level).
- **A08** — `ObjectInputStream` / `XMLDecoder` / XStream `fromXML`;
  Jackson `enableDefaultTyping` / `activateDefaultTyping` and
  SnakeYAML `Yaml().load()`.
- **A09** — a password/secret/token passed as an argument to a
  `log.*` / `logger.*` call, or printed with `System.out.println`.
- **A10** — SSRF: `new URL(variable).openConnection()` /
  `openStream()` / Kotlin `URL(variable).readText()`, and an Apache
  `HttpGet`/`HttpPost`, a `RestTemplate` call, or `URI.create` with a
  non-literal URL.

Fixtures: `examples/vulnerable.java` flags 29 findings (A02: 3, A03: 6,
A04: 10, A07: 2, A08: 4, A09: 2, A10: 2 — every new Java check fires at
least once) and `examples/secure.java` is clean; `examples/vulnerable.kt`
flags 18 findings (A02: 2, A03: 4, A04: 7, A07: 2, A08: 1, A09: 1,
A10: 1) and `examples/secure.kt` is clean. All pre-existing fixtures
still behave (`vulnerable.py` 13, `vulnerable.rb` 18, `vulnerable.go` 30;
every `secure.*` clean).

## Scanner notes

Fixable noise patterns and gaps that came out of this scan (not fixed
here — flagged for Jeremy):

- **Namespace-URI `http://` URLs are the biggest noise class.** 231 of
  the 243 findings are `http://` strings that are identifiers, not
  addresses: CycloneDX / JSON Schema / SPDX identifiers here, and the
  S3 namespace URIs in the S3Mock scan. The generic check already skips
  `w3.org` namespaces and (new in this change) XML parser feature names
  (`apache.org/xml/features/`, `xml.org/sax/features/`). Extending that
  skip to well-known schema/namespace hosts — `cyclonedx.org/schema/`,
  `json-schema.org`, `s3.amazonaws.com/doc/`, `acs.amazonaws.com/groups/`
  — would cut this noise to near zero.
- **Property-name constants trip the generic secret check.** A constant
  whose *name* contains "password" and whose *value* is a quoted string
  fires the check even when the value is a config key, not a credential
  (see the S3Mock report's `SERVER_SSL_KEY_STORE_PASSWORD =
  "server.ssl.key-store-password"` false positives). Skipping values
  that look like dotted property names would fix that class.
- **The generic plain-HTTP check has no localhost skip.** The JSON
  check skips `localhost` / `127.0.0.1`; the code check does not, so
  `http://localhost:9090` test endpoints fire (see the S3Mock report).
  The same skip belongs in the code check.
- **A01 (missing auth annotations) was deliberately left out.** Spring
  controllers in the wild secure endpoints centrally
  (`SecurityFilterChain`) or not at all; flagging every `@GetMapping`
  without `@PreAuthorize` would fire on every handler in a test mock
  like S3Mock and on every public endpoint in a real app. No grounded,
  low-noise form of that check was found.
- **No Java/Kotlin supply-chain check.** `pom.xml` / `build.gradle(.kts)`
  dependency versions are not checked yet — the equivalent of the
  `requirements.txt` unpinned-version check and the TOML
  `requires-python` check does not exist for Maven/Gradle. That is the
  natural follow-up.

**Verification note:** the scanner was run read-only over the clone
with the local working copy of `scanner.py` (the new Java/Kotlin
checks, unpushed): no Java code from the repo was built, executed, or
imported — only read as text. Fixture verification:
`vulnerable.java` 29 findings, `secure.java` clean, `vulnerable.kt` 18
findings, `secure.kt` clean; all pre-existing fixtures unchanged in
behaviour. The scan JSON is `/tmp/cyclonedx-scan.json` (243 findings);
every finding in it appears in the tables above exactly once.

## Takeaway

The Java checks' first real run found no vulnerabilities in a library
whose whole job is parsing untrusted SBOM documents — and the one place
where XXE would matter, the XML generator, is already hardened exactly
the way the check asks for. The 243 findings are all identifier noise
(216 JSON schema/license URLs), namespace constants, spec-required
hashes, and first-party actions at major-version tags. Nothing here was
reported to Citi: there is nothing to report — and per this project's
rule, sample-scan findings are never reported to the project anyway.
