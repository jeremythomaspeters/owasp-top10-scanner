# Sample scan: Mastodon Ruby backend

A real-world scan of the Ruby backend of
[mastodon/mastodon](https://github.com/mastodon/mastodon)
(shallow-cloned 2026-12-20, commit
`404178eb7d9a31ea55464c1811dff2eb26fcafe5`), run with the scanner at
repo HEAD `e165d93f` (the commit that added the Ruby checks):

```bash
python3 scanner.py --json ~/workspace/mastodon
```

The frontend scan is the companion report
[`mastodon-scan-2026-12-20.md`](mastodon-scan-2026-12-20.md) (19 findings,
zero confirmed vulnerabilities). This report covers the other half: the
Ruby on Rails backend — `app/`, `lib/`, `config/`, `db/` — with `spec/`
test files excluded, which is the scanner's default. The whole-repo run
found **123 findings**; 17 of those are the frontend findings already
triaged in the companion report, and the remaining **106 are the Ruby
findings triaged here**. (The companion report's #17 and #18, two
`spec/support/schema/*.json` identifiers, no longer appear at all: `spec/`
is excluded by default, so this run never saw them.)

## Scanner check

The workspace copy of `scanner.py` was verified before the scan: its
SHA-256 matches the file at repo HEAD `e165d93f` exactly, so it includes
all 12 Ruby checks (A05 SQL/shell/eval/`html_safe`/`send` interpolation,
A04 `Digest::MD5`/`SHA1` + ECB, A08 `YAML.load`/`Marshal.load`, A01
`skip_before_action` CSRF/auth, A02 `force_ssl`/`hosts.clear`) and the
RSpec test-file skip. No sync was needed. The morning's lesson (the
workspace copy going stale after the Dec 16 pushes) was checked for, not
assumed away.

## Result

**106 Ruby findings: A01: 6, A04: 66, A05: 33, A08: 1 — zero confirmed
vulnerabilities.**

All 106 were read in context. 35 are acceptable by design (intentionally
public federation endpoints, framework-idiomatic auth replacements,
sanitized/escaped output pipelines, operator-only migrations interpolating
developer-written identifiers) and 71 are false positives (JSON-LD
namespace identifiers that are never fetched, MD5 used only for cache
keys, test/dev-only placeholder passwords, empty-string `html_safe`,
a guard-check predicate mistaken for a marker). Nothing in the backend
scan is a real issue.

## Findings and triage

| # | Finding | File:line | Verdict |
|---|---------|-----------|---------|
| 1 | A01 HIGH — Authentication skipped for controller actions | `app/controllers/activitypub/inboxes_controller.rb:10` — `skip_before_action :authenticate_user!` | Acceptable. Federation inbox is intentionally unauthenticated (remote servers have no local user); protected by `require_actor_signature!` (HTTP signatures). |
| 2 | A01 HIGH — CSRF protection skipped | `app/controllers/api/fasp/base_controller.rb:10` — `skip_forgery_protection` | Acceptable. Server-to-server FASP API where a browser CSRF token cannot apply; authenticated per request via Ed25519 HTTP signatures plus a SHA-256 content-digest, with a 5-minute freshness window. |
| 3 | A01 HIGH — CSRF protection skipped | `app/controllers/api/web/push_subscriptions_controller.rb:9` — `skip_forgery_protection only: :destroy` | Acceptable. `destroy` is authenticated by an unguessable signed unsubscribe token (`generates_token_for :unsubscribe`, expiring); the CSRF skip is needed for the token link, and an attacker without the token cannot delete anything. |
| 4 | A01 HIGH — CSRF protection skipped | `app/controllers/application_controller.rb:34` — `skip_before_action :verify_authenticity_token, only: :raise_not_found` | False positive. `raise_not_found` only raises a RoutingError (404) and performs no state change, so there is no CSRF impact to protect. |
| 5 | A01 HIGH — CSRF protection skipped | `app/controllers/auth/omniauth_callbacks_controller.rb:5` — `skip_before_action :verify_authenticity_token` | Acceptable. Standard OmniAuth callback skip — the identity provider POSTs cross-site so no Rails CSRF token can be present; protected by OmniAuth's state parameter, with `omniauth-rails_csrf_protection` guarding the request phase. |
| 6 | A01 HIGH — Authentication skipped for controller actions | `app/controllers/instance_actors_controller.rb:10` — `skip_before_action :authenticate_user! # From `AccountOwnedConcern`` | Acceptable. Intentionally public ActivityPub actor endpoint serving only public data (id, public key, inbox/outbox) for the instance representative account. |
| 7 | A04 CRITICAL — Hardcoded secret or password | `config/environments/test.rb:84` — `password: '123456',` | False positive. Test-environment-only fake PAM data, gated on `ENV['PAM_ENABLED'] == 'true'`; never a real credential. |
| 8 | A04 CRITICAL — Hardcoded secret or password | `db/seeds/04_admin.rb:12` — `password: 'mastodonadmin',` | Acceptable. Development-only seed guarded by `Rails.env.development?` with a documented default local admin password; it never runs in production. |
| 9 | A04 HIGH — Weak hash algorithm (Digest::MD5 / Digest::SHA1) | `app/controllers/api/v2/search_controller.rb:49` — `refresh_key = "fasp:account_search:#{Digest::MD5.base64digest(params[:q])}"` | False positive. MD5 is used only to build a dedup/cache key for an async-refresh record from the search query, not for security. |
| 10 | A04 HIGH — Weak hash algorithm (Digest::MD5 / Digest::SHA1) | `app/models/setting.rb:68` — `@cache_prefix_by_startup //= Digest::MD5.hexdigest(default_settings.to_s)` | False positive. MD5 is used only as a cache-key prefix derived from default settings, not for integrity or authentication. |
| 11 | A04 HIGH — Weak hash algorithm (Digest::MD5 / Digest::SHA1) | `app/workers/fasp/account_search_worker.rb:9` — `async_refresh = AsyncRefresh.new("fasp:account_search:#{Digest::MD5.base64digest(query)}")` | False positive. Same as the search-controller finding — MD5 only builds an async-refresh dedup key from the query string. |
| 12 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:17` — `emoji: { 'toot' => 'http://joinmastodon.org/ns#', 'Emoji' => 'toot:Emoji' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 13 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:18` — `featured: { 'toot' => 'http://joinmastodon.org/ns#', 'featured' => { '@id' => 'toot:featured', '@type' => '…` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 14 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:19` — `property_value: { 'schema' => 'http://schema.org#', 'PropertyValue' => 'schema:PropertyValue', 'value' => '…` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 15 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:20` — `atom_uri: { 'ostatus' => 'http://ostatus.org#', 'atomUri' => 'ostatus:atomUri' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 16 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:21` — `conversation: { 'ostatus' => 'http://ostatus.org#', 'inReplyToAtomUri' => 'ostatus:inReplyToAtomUri', 'conv…` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 17 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:22` — `focal_point: { 'toot' => 'http://joinmastodon.org/ns#', 'focalPoint' => { '@container' => '@list', '@id' =>…` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 18 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:23` — `blurhash: { 'toot' => 'http://joinmastodon.org/ns#', 'blurhash' => 'toot:blurhash' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 19 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:24` — `discoverable: { 'toot' => 'http://joinmastodon.org/ns#', 'discoverable' => 'toot:discoverable' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 20 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:25` — `indexable: { 'toot' => 'http://joinmastodon.org/ns#', 'indexable' => 'toot:indexable' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 21 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:26` — `memorial: { 'toot' => 'http://joinmastodon.org/ns#', 'memorial' => 'toot:memorial' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 22 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:27` — `voters_count: { 'toot' => 'http://joinmastodon.org/ns#', 'votersCount' => 'toot:votersCount' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 23 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:28` — `suspended: { 'toot' => 'http://joinmastodon.org/ns#', 'suspended' => 'toot:suspended' },` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 24 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:29` — `attribution_domains: { 'toot' => 'http://joinmastodon.org/ns#', 'attributionDomains' => { '@id' => 'toot:at…` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 25 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:31` — `'toot' => 'http://joinmastodon.org/ns#',` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 26 | A04 MEDIUM — Plain HTTP URL in code | `app/helpers/context_helper.rb:39` — `'quoteUri' => 'http://fedibird.com/ns#quoteUri',` | False positive. JSON-LD context namespace identifier emitted in ActivityPub documents, never fetched as a URL. |
| 27 | A04 MEDIUM — Plain HTTP URL in code | `app/lib/link_details_extractor.rb:228` — `str.start_with?(%r{https?://}) ? str : "http://#{str}"` | False positive. Fallback scheme prefix for a scheme-less `og:site` hostname, used only as the stored/displayed `provider_url` of a link preview card — Mastodon never fetches it. Closest to a real issue in this group, but it produces a user-clickable link, not an HTTP request. |
| 28 | A04 MEDIUM — Plain HTTP URL in code | `app/lib/rss/builder.rb:27` — `rss['xmlns:webfeeds'] = 'http://webfeeds.org/rss/1.0'` | False positive. XML namespace identifier in the RSS document root, never fetched as a URL. |
| 29 | A04 MEDIUM — Plain HTTP URL in code | `app/lib/rss/builder.rb:28` — `rss['xmlns:media']    = 'http://search.yahoo.com/mrss/'` | False positive. XML namespace identifier (Media RSS) in the RSS document root, never fetched as a URL. |
| 30 | A04 MEDIUM — Plain HTTP URL in code | `app/lib/webfinger.rb:115` — `"http://#{@domain}/.well-known/webfinger?resource=#{@uri}"` | False positive. This URL is fetched via `Request`, but only in the `.onion`-domain branch, where http is correct by design (Tor onion routing provides the encryption/authentication); all clearnet domains use the https branch. |
| 31 | A04 MEDIUM — Plain HTTP URL in code | `app/lib/webfinger.rb:123` — `"http://#{@domain}/.well-known/host-meta"` | False positive. Same as the line above: fetched only for `.onion` domains, where http is the correct scheme; clearnet uses https. |
| 32 | A04 MEDIUM — Plain HTTP URL in code | `app/models/remote_follow.rb:64` — `acct_resource&.link('http://ostatus.org/schema/1.0/subscribe', 'template')` | False positive. The http string is a `rel` lookup key into the already-fetched Webfinger JRD response, never itself fetched. |
| 33 | A04 MEDIUM — Plain HTTP URL in code | `app/serializers/node_info/discovery_serializer.rb:9` — `[{ rel: 'http://nodeinfo.diaspora.software/ns/schema/2.0', href: nodeinfo_schema_url }]` | False positive. `rel` is a fixed protocol identifier in the NodeInfo discovery document; the actual href is a generated https URL, never fetched by Mastodon. |
| 34 | A04 MEDIUM — Plain HTTP URL in code | `app/serializers/webfinger_serializer.rb:22` — `{ rel: 'http://webfinger.net/rel/profile-page', type: 'text/html', href: profile_page_href },` | False positive. `rel` is a fixed Webfinger link-relation identifier in the served JRD; the href is a generated https profile URL. |
| 35 | A04 MEDIUM — Plain HTTP URL in code | `app/serializers/webfinger_serializer.rb:24` — `{ rel: 'http://ostatus.org/schema/1.0/subscribe', template: "#{authorize_interaction_url}?uri={uri}" },` | False positive. `rel` is a fixed OStatus link-relation identifier; the template URL is generated from the local https `authorize_interaction_url`. |
| 36 | A04 MEDIUM — Plain HTTP URL in code | `app/serializers/webfinger_serializer.rb:28` — `x << { rel: 'http://webfinger.net/rel/avatar', type: object.avatar.content_type, href: full_asset_url(objec…` | False positive. `rel` is a fixed Webfinger link-relation identifier; the href is the locally hosted avatar URL. |
| 37 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:5` — `add_preloaded("http://w3id.org/identity/v1") do` | False positive. Preloaded JSON-LD context key registered locally precisely so the library does not fetch the context document over the network; it is an identifier, not a request. |
| 38 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:15` — `"Organization" => TermDefinition.new("Organization", id: "http://schema.org/Organization", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 39 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:16` — `"Person" => TermDefinition.new("Person", id: "http://schema.org/Person", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 40 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:17` — `"PostalAddress" => TermDefinition.new("PostalAddress", id: "http://schema.org/PostalAddress", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 41 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:18` — `"about" => TermDefinition.new("about", id: "http://schema.org/about", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 42 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:20` — `"address" => TermDefinition.new("address", id: "http://schema.org/address", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 43 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:21` — `"addressCountry" => TermDefinition.new("addressCountry", id: "http://schema.org/addressCountry", simple: tr…` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 44 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:22` — `"addressLocality" => TermDefinition.new("addressLocality", id: "http://schema.org/addressLocality", simple:…` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 45 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:23` — `"addressRegion" => TermDefinition.new("addressRegion", id: "http://schema.org/addressRegion", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 46 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:29` — `"created" => TermDefinition.new("created", id: "http://purl.org/dc/terms/created", type_mapping: "http://ww…` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 47 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:30` — `"creator" => TermDefinition.new("creator", id: "http://purl.org/dc/terms/creator", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 48 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:33` — `"dc" => TermDefinition.new("dc", id: "http://purl.org/dc/terms/", simple: true, prefix: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 49 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:34` — `"description" => TermDefinition.new("description", id: "http://schema.org/description", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 50 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:38` — `"email" => TermDefinition.new("email", id: "http://schema.org/email", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 51 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:40` — `"familyName" => TermDefinition.new("familyName", id: "http://schema.org/familyName", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 52 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:41` — `"givenName" => TermDefinition.new("givenName", id: "http://schema.org/givenName", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 53 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:46` — `"image" => TermDefinition.new("image", id: "http://schema.org/image", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 54 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:51` — `"member" => TermDefinition.new("member", id: "http://schema.org/member", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 55 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:52` — `"memberOf" => TermDefinition.new("memberOf", id: "http://schema.org/memberOf", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 56 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:53` — `"name" => TermDefinition.new("name", id: "http://schema.org/name", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 57 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:60` — `"postalCode" => TermDefinition.new("postalCode", id: "http://schema.org/postalCode", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 58 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:72` — `"schema" => TermDefinition.new("schema", id: "http://schema.org/", simple: true, prefix: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 59 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:77` — `"streetAddress" => TermDefinition.new("streetAddress", id: "http://schema.org/streetAddress", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 60 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:78` — `"title" => TermDefinition.new("title", id: "http://purl.org/dc/terms/title", simple: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 61 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:80` — `"url" => TermDefinition.new("url", id: "http://schema.org/url", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 62 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_identity.rb:85` — `alias_preloaded("https://w3id.org/identity/v1", "http://w3id.org/identity/v1")` | False positive. Alias mapping the https context key to the preloaded http key so both resolve locally without a network fetch. |
| 63 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_security.rb:5` — `add_preloaded("http://w3id.org/security/v1") do` | False positive. Preloaded JSON-LD context key registered locally precisely so the library does not fetch the context document over the network; it is an identifier, not a request. |
| 64 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_security.rb:18` — `"created" => TermDefinition.new("created", id: "http://purl.org/dc/terms/created", type_mapping: "http://ww…` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 65 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_security.rb:19` — `"creator" => TermDefinition.new("creator", id: "http://purl.org/dc/terms/creator", type_mapping: "@id"),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 66 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_security.rb:20` — `"dc" => TermDefinition.new("dc", id: "http://purl.org/dc/terms/", simple: true, prefix: true),` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 67 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_security.rb:49` — `alias_preloaded("https://w3id.org/security/v1", "http://w3id.org/security/v1")` | False positive. Alias mapping the https context key to the preloaded http key so both resolve locally without a network fetch. |
| 68 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_vcdi2.rb:8` — `add_preloaded("http://w3id.org/security/data-integrity/v2") do` | False positive. Preloaded JSON-LD context key registered locally precisely so the library does not fetch the context document over the network; it is an identifier, not a request. |
| 69 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_vcdi2.rb:10` — `"DataIntegrityProof" => TermDefinition.new("DataIntegrityProof", id: "https://w3id.org/security#DataIntegri…` | False positive. JSON-LD term-definition identifier (vocabulary namespace), never fetched. |
| 70 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_vcdi2.rb:16` — `alias_preloaded("https://w3id.org/security/data-integrity/v2", "http://w3id.org/security/data-integrity/v2")` | False positive. Alias mapping the https context key to the preloaded http key so both resolve locally without a network fetch. |
| 71 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_webfinger.rb:6` — `add_preloaded("http://purl.archive.org/socialweb/webfinger") do` | False positive. Preloaded JSON-LD context key registered locally precisely so the library does not fetch the context document over the network; it is an identifier, not a request. |
| 72 | A04 MEDIUM — Plain HTTP URL in code | `config/initializers/json_ld_webfinger.rb:13` — `alias_preloaded("https://purl.archive.org/socialweb/webfinger", "http://purl.archive.org/socialweb/webfinger")` | False positive. Alias mapping the https context key to the preloaded http key so both resolve locally without a network fetch. |
| 73 | A05 HIGH — SQL query built with string interpolation | `app/models/account_statuses_cleanup_policy.rb:88` — `Status.connection.execute("SELECT MAX(id) FROM (#{subquery.to_sql}) t").values.first.first` | Acceptable. The interpolated text is ActiveRecord-generated SQL from a query whose only parameters are integer IDs (`min_id`/`max_id`); no user string reaches the SQL. |
| 74 | A05 HIGH — SQL query built with string interpolation | `db/post_migrate/20240603195202_change_read_me_scope_to_profile.rb:15` — `Doorkeeper::Application.where("scopes LIKE '%#{old_scope}%'").in_batches do /applications/` | Acceptable. `old_scope` is the fixed literal `'read:me'` from `up`/`down`; operator-run migration, no untrusted data. |
| 75 | A05 HIGH — SQL query built with string interpolation | `db/post_migrate/20240603195202_change_read_me_scope_to_profile.rb:16` — `applications.update_all("scopes = replace(scopes, '#{old_scope}', '#{new_scope}')")` | Acceptable. Both values are fixed literals (`'read:me'` → `'profile'`); operator-run migration. |
| 76 | A05 HIGH — SQL query built with string interpolation | `db/post_migrate/20240603195202_change_read_me_scope_to_profile.rb:19` — `Doorkeeper::AccessToken.where("scopes LIKE '%#{old_scope}%'").in_batches do /access_tokens/` | Acceptable. Same fixed literal `'read:me'` as the line above; operator-run migration. |
| 77 | A05 HIGH — SQL query built with string interpolation | `db/post_migrate/20240603195202_change_read_me_scope_to_profile.rb:20` — `access_tokens.update_all("scopes = replace(scopes, '#{old_scope}', '#{new_scope}')")` | Acceptable. Same fixed literals as the line above; operator-run migration. |
| 78 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/cli/maintenance.rb:825` — `database_connection.execute("REINDEX INDEX #{name}")` | Acceptable. All callers pass hardcoded index-name symbols (`:search_index`, `:index_accounts_on_uri`, etc.); CLI maintenance command run by the operator, not user input. |
| 79 | A05 HIGH — Shell command built with string interpolation | `lib/mastodon/migration_helpers.rb:49` — `super "The index `#{index_name}` seems to be corrupted, it contains duplicate rows. " \` | False positive. This is an exception *message* string, not a shell command; nothing is executed. |
| 80 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:195` — `execute("ALTER TABLE #{source} VALIDATE CONSTRAINT #{key_name};")` | Acceptable. Table/constraint names come from migration code arguments (developer-written identifiers); operator-run migration, no untrusted data. |
| 81 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:495` — `execute("ALTER SEQUENCE #{seq_name} OWNED BY #{table}.#{temp_column}")` | Acceptable. `seq_name` is extracted by regex from the column's own DB default (`nextval('…')`), and table/column are migration arguments; operator-run migration. |
| 82 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:522` — `execute("ALTER TABLE #{fk.from_table} RENAME CONSTRAINT " +` | Acceptable. Constraint names are SHA-256-derived identifiers (`concurrent_foreign_key_name`) and table names come from migration code; operator-run migration. |
| 83 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:533` — `execute("ALTER TABLE #{old_fk['src_table']} RENAME CONSTRAINT " +` | Acceptable. Same SHA-256-derived constraint names, with table names read from the DB's own foreign-key metadata; operator-run migration. |
| 84 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:539` — `execute("ALTER TABLE #{table} ADD PRIMARY KEY USING INDEX " +` | Acceptable. Index name is the fixed pattern `index_#{table}_on_#{column}` from migration arguments; operator-run migration. |
| 85 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:608` — `execute("DROP TRIGGER IF EXISTS #{trigger} ON #{table}")` | Acceptable. Trigger name is SHA-256-derived (`rename_trigger_name`) and table is a migration argument; operator-run migration. |
| 86 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:609` — `execute("DROP FUNCTION IF EXISTS #{trigger}()")` | Acceptable. Same SHA-256-derived trigger name as the line above; operator-run migration. |
| 87 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:614` — `execute("DROP TRIGGER IF EXISTS #{trigger}_insert")` | Acceptable. Same SHA-256-derived trigger name as above, MySQL variant; operator-run migration. |
| 88 | A05 HIGH — SQL query built with string interpolation | `lib/mastodon/migration_helpers.rb:615` — `execute("DROP TRIGGER IF EXISTS #{trigger}_update")` | Acceptable. Same SHA-256-derived trigger name as above, MySQL variant; operator-run migration. |
| 89 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/controllers/admin/domain_blocks_controller.rb:51` — `flash.now[:alert] = I18n.t('admin.domain_blocks.existing_domain_block_html', name: existing_domain_block.do…` | Acceptable. Rails escapes interpolations in `_html` translations, and the URL comes from a path helper; the domain is admin-entered and escaped. |
| 90 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/helpers/admin/disputes_helper.rb:10` — `.html_safe` | Acceptable. Interpolated values are `content_tag` spans (escaped usernames) inside a fixed locale string. |
| 91 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/helpers/application_helper.rb:256` — `content_tag(:script, json_escape(json).html_safe, id: 'initial-state', type: 'application/json')` | Acceptable. JSON is `json_escape`d and placed in a non-executable `application/json` script block. |
| 92 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/helpers/formatting_helper.rb:56` — `Redcarpet::Markdown.new(Redcarpet::Render::HTML, escape_html: true, no_images: true).render(text).html_safe…` | Acceptable. Redcarpet renders with `escape_html: true` and `no_images: true`, so raw HTML in the input is escaped. |
| 93 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/helpers/settings_helper.rb:32` — `.html_safe # rubocop:disable Rails/OutputSafety` | Acceptable. The value is an SVG generated by RQRCode (`as_svg`) for a server-issued TOTP QR code, not raw user markup. |
| 94 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/helpers/statuses_helper.rb:109` — `content_tag(:script, json_escape(json).html_safe, type: 'application/ld+json')` | Acceptable. Same `json_escape` + non-executable script pattern as `application_helper.rb:256` (`application/ld+json`). |
| 95 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/helpers/wrapstodon_helper.rb:18` — `content_tag(:script, json_escape(json_string).html_safe, type: 'application/json', id: 'wrapstodon-data')` | Acceptable. Same `json_escape` + `application/json` script pattern as `application_helper.rb:256`. |
| 96 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/emoji_formatter.rb:17` — `raise ArgumentError unless html.html_safe?` | False positive. This only *checks* whether the input is already marked safe (`html_safe?` predicate); it marks nothing safe. |
| 97 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/emoji_formatter.rb:68` — `tree.to_html.html_safe # rubocop:disable Rails/OutputSafety` | Acceptable. Input was required to already be safe HTML (line 17); Nokogiri re-serializes it and inserted nodes are built with `create_text_node` / `image_tag` / `content_tag`. |
| 98 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/html_aware_formatter.rb:21` — `reformat.html_safe # rubocop:disable Rails/OutputSafety` | Acceptable. `reformat` returns `Sanitize.fragment(text, Sanitize::Config::MASTODON_STRICT)` — sanitized HTML. |
| 99 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/html_aware_formatter.rb:24` — `''.html_safe` | False positive. Empty string literal; nothing to escape. |
| 100 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/html_aware_formatter.rb:30` — `return ''.html_safe if text.blank?` | False positive. Empty string literal; nothing to escape. |
| 101 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/text_formatter.rb:34` — `return add_quote_fallback('').html_safe if text.blank? # rubocop:disable Rails/OutputSafety` | Acceptable. Output is an empty string plus an optional quote link built from an escaped `shortened_link` URL. |
| 102 | A05 MEDIUM — Unescaped output marked as safe HTML | `app/lib/text_formatter.rb:49` — `html.html_safe # rubocop:disable Rails/OutputSafety` | Acceptable. The HTML is assembled in `rewrite` with every raw text segment passed through `h()` and every link/mention built with escaped helpers. |
| 103 | A05 MEDIUM — Unescaped output marked as safe HTML | `config/initializers/simple_form.rb:8` — `options[:append].to_s.html_safe if options[:append].present? # rubocop:disable Rails/OutputSafety` | Acceptable. The only caller passes `"@#{site_hostname}"`, a server-configured hostname, not user input. |
| 104 | A05 MEDIUM — Unescaped output marked as safe HTML | `config/initializers/simple_form.rb:30` — `options[:warning_hint].to_s.html_safe if options[:warning_hint].present? # rubocop:disable Rails/OutputSafety` | Acceptable. All callers pass fixed I18n translation strings (admin settings hints), not user input. |
| 105 | A05 MEDIUM — Unescaped output marked as safe HTML | `lib/vite/tagger.rb:67` — `preamble = <<~REACT_PREAMBLE_CODE.html_safe # rubocop:disable Rails/OutputSafety` | Acceptable. Fixed JS preamble with only the React Refresh bundle path interpolated, which comes from the server-side Vite resolver; dev-server only. |
| 106 | A08 HIGH — Unsafe deserialization (YAML.load / Marshal.load) | `lib/tasks/yaml_lint.rake:9` — `YAML.load(ERB.new(File.read(file)).result, aliases: true)` | False positive. Parses only the repo's own trusted `config/*.yml` files in a developer-run lint task — and Psych 4's `YAML.load` is safe-load by default; no untrusted input reaches it. |

## Scanner notes

Several fixable noise patterns came out of this scan (not fixed here —
flagged for Jeremy):

- **Identifier URIs.** 59 of the 61 A04 plain-HTTP findings are
  vocabulary/namespace identifiers, not URLs that are ever requested:
  JSON-LD context namespace and term-definition URIs
  (`http://joinmastodon.org/ns#`, `http://schema.org`,
  `http://ostatus.org#`, `http://purl.org/dc/terms/`,
  `http://www.w3.org/2001/XMLSchema#`, `http://w3id.org/...`),
  Webfinger/NodeInfo `rel` link-relation identifiers, and RSS `xmlns`
  namespace URIs. These are fixed strings defined by the
  ActivityPub/JSON-LD/Webfinger specs and cannot be changed to https
  without breaking interoperability — remote implementations match on the
  exact http strings. The scanner could skip: (a) any `http://` string
  used as a JSON-LD context key, term-definition `id`/`type_mapping`, or
  namespace-prefix value; (b) `rel` values in link-relation hashes;
  (c) `xmlns:*` attribute values; (d) `add_preloaded` /
  `alias_preloaded` arguments, which exist precisely to prevent network
  fetches. This is the same identifier-URI class flagged in the frontend
  report (OStatus `rel`, JSON Schema `$schema`/`id`), now at much larger
  scale — 59 findings in one codebase.
- **The two genuinely fetched http URLs** (`app/lib/webfinger.rb:115,123`)
  are false positives for a different reason: the http branch fires only
  for `.onion` domains, where http is correct because Tor provides the
  transport security; clearnet domains always use https. A scanner
  refinement would be to flag only http URLs constructed without a
  scheme-conditional/onion guard.
- **Closest to a real issue (still a false positive):**
  `app/lib/link_details_extractor.rb:228` defaults a scheme-less `og:site`
  value to `http://`, producing a user-clickable provider link in preview
  cards — but the value comes from the target site's own metadata and
  Mastodon never fetches it, so it is at most a cosmetic/default-scheme
  choice, not an insecure request.
- **Empty-string and guard-check `html_safe`.** `''.html_safe` and
  `html.html_safe?` (a predicate, not a marker) should never be flagged.
- **`json_escape(...).html_safe` inside `<script type="application/json">`
  / `application/ld+json`.** A safe, standard Rails idiom — the JSON is
  escaped and the block is non-executable.
- **Sanitized/escaped pipelines.** `Sanitize.fragment` with a strict
  config, Redcarpet with `escape_html: true`, and `h()`-escaped builders
  (`TextFormatter#rewrite`) mean the final `.html_safe` is safe by
  construction.
- **Identifier interpolation in operator-only code.** Migrations,
  `migration_helpers.rb`, and the maintenance CLI interpolate
  table/column/index/constraint names that come from developer-written
  migration code, hardcoded symbols, or SHA-256-derived names — never
  from user input. The scanner could skip `db/` migrations and
  `lib/mastodon/migration_helpers.rb` entirely, or at least distinguish
  identifier interpolation from value interpolation. Fixed-literal
  interpolation (`'read:me'` → `'profile'`) is not injectable either.
- **Non-executed strings.** The `CorruptionError` message
  (`migration_helpers.rb:49`) was misclassified as a shell command — the
  scanner should not treat exception-message strings as command
  execution.
- **Context-free auth/hash/secret flags.** `skip_before_action` /
  `skip_forgery_protection` fired regardless of replacement
  authentication (HTTP signatures, signed tokens, OmniAuth state);
  `Digest::MD5` fired regardless of use (all three are cache/dedup keys,
  never password, token, or integrity hashing); hardcoded-string
  detection fired on test fixtures and a dev-only seed; `YAML.load`
  fired without checking the input source (trusted repo files) or that
  Psych 4 defaults to safe loading. These checks need allowlisting or
  context-awareness for framework-idiomatic patterns.

## Takeaway

A scanner's job is not to find 106 vulnerabilities — it is to narrow a
large, mature codebase down to a handful of lines worth a human reading.
Every finding above was read in context before being labelled. The Ruby
checks did their job here the same way the frontend checks did: the
backend of a major open-source project, scanned end to end, produced
nothing that needs fixing — and the scan still paid for itself by
surfacing a concrete list of noise patterns to teach the scanner next.

Nothing here was reported to Mastodon: there is nothing to report — and
per this project's rule, sample-scan findings are never reported to the
project anyway. Nothing was pushed to GitHub for this report.
