# Changelog

All notable changes to `dhanush167/laravel-rampart` are documented in
this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project follows [Semantic Versioning](https://semver.org/).

The history of the package this one is based on, up to its 1.9.0, is in
[docs/upstream-changelog.md](docs/upstream-changelog.md).

## [Unreleased]

### Renamed to Laravel Rampart

- **The Composer package is now `dhanush167/laravel-rampart`** (was
  `dhanush167/laravel-threat-detection`), so it is not taken for the package it was forked from.
  Only that name changed: the `threat-detection:` commands, `config/threat-detection.php`, the
  `THREAT_DETECTION_*` variables, the tables and the `Dhanush167\ThreatDetection` namespace are the
  same. See [UPGRADING.md](UPGRADING.md#the-package-has-a-new-name).

First step towards an application-layer firewall (Phase 0 of the plan in
`WAF-ARCHITECTURE-REVIEW.md`). Nothing here blocks a request: it makes the
client address trustworthy, makes the counters work on more servers, and takes
slow work off the visitor's clock.

### Requirements

- **PHP 8.4 or newer** (was 8.2). Laravel stays at 12 and 13. CI now runs
  PHP 8.4 and 8.5 against both.

### Security

- **The client address is resolved safely behind Cloudflare.** `CF-Connecting-IP`
  is believed only when the connection itself comes from a Cloudflare range
  (`ClientIpResolver`, `proxy.cloudflare.*`). From anywhere else it is ignored,
  so a client reaching the origin directly cannot borrow a whitelisted address.
  Behind Cloudflare with no `TrustProxies`, every visitor no longer looks like
  the same edge address.
- **IPv6 clients are counted by their /64.** One subscriber owns 2^64
  addresses and could rotate through them to stay under any per-address count.

### Added

- **A counter layer** (`counters.driver`, `THREAT_DETECTION_COUNTER_DRIVER`).
  Flood detection used to switch itself off on the `file` and `database` cache
  stores, which is the default on a typical Apache and MySQL host. It now falls
  back to **APCu** when that is installed, and reads the cache store's *driver*
  rather than its name. Counter keys are prefixed `threat-detection:counter:`.
- **`threat-detection:doctor` checks:** the time-window indexes, the age of the
  bundled Cloudflare list, session-based routes that change state without
  Laravel's CSRF middleware, CSRF exclusions that switch it off entirely, and
  the session cookie flags in production.
- **An index migration** (`add_indexes_to_threat_logs_table`) for `created_at`,
  `(ip_address, created_at)` and `(threat_level, created_at)`. Publish and run
  it; it is safe on an existing table and safe to run twice.
- `composer bench` (`tests/Benchmark`) measures what the firewall adds to a
  request, so a change can be compared before and after.
- A CI workflow (`.github/workflows/tests.yml`) and coverage threshold script.

### Changed

- **Medium and low detections are written after the response is sent**
  (`queue.defer`, `THREAT_DETECTION_DEFER_WRITES`, on by default). High
  severity is still written before the application runs, so a request that
  kills the process cannot take its own evidence with it. Calling the service
  directly still writes before it returns. Set the option to `false` to restore
  the old behaviour.
- **Slack alerts time out after 3 seconds** (the HTTP client's default is 30)
  and are capped at `notifications.max_per_minute` (20) a minute.
- The validator map is read once per scan, not once per pattern.

### Phase 1: what is scanned (closes the coverage gaps in the architecture review, G1 to G14)

Every item below was reproduced with a real request through the shipped
middleware on default configuration before it was fixed, and has a regression
test (`tests/Feature/CoverageGapsTest.php`).

#### Security

- **Cookies, the Referer and Origin, and every header value are scanned.** An
  injection in a cookie or the Referer was never looked at, and only the first two
  values of a repeated header were. Cookies and the Referer run attack patterns of
  medium or high severity only, so session cookies and search-engine Referers do
  not become noise. The framework's own cookies and anything Laravel-encrypted
  (which begins `eyJ` and so looks like a JWT) are skipped.
- **Bodies that are not a form or JSON are scanned**: XML (XXE), `text/plain`,
  GraphQL, and JSON that does not parse. They reached only the evasion patterns.
  Over 64 KB, the first and last 29 KB are read from the stream, never buffered
  whole, and the request is reported as oversized; an XXE declaration is in the
  first bytes, so padding no longer hides it.
- **Padding no longer hides a payload.** A form or JSON segment over the scan
  budget is reduced to the fields that could hold an attack and fitted to the
  budget fairly (small fields whole, large ones sharing the rest), so filler in
  one field, even filler containing a semicolon, cannot push another field out
  of view. The request is still reported as `Oversized Request Segment`.
- **Uploaded files are inspected** (`UploadInspector`, `uploads.*`): executable
  extensions including the Windows/IIS spellings (`shell.php.`, `shell.asp;.jpg`),
  an executable word inside the name (`shell.php.jpg`), PHP code in the first
  bytes of any file, and scripts in SVGs.
- **MySQL versioned comments are unwrapped, not deleted.** `/*!50000UNION*/` is
  `UNION` to MySQL; stripping it as a comment erased the keyword. Line comments
  (`UNION#x`+newline, `UNION-- x`+newline) are matched as an additional view.
- **Overlong UTF-8** (`%c0%af` as `/`) is decoded and reported as an evasion, and
  fullwidth forms (`＜script＞`) are folded to ASCII.
- **New signatures:** SQL tautologies (`' OR '1'='1`, `admin' or true`), a closed
  quote followed by a comment (`admin'--`), error-based functions (`extractvalue`,
  `updatexml`), and command substitution (`$(id)`, `` `whoami` ``).
- **SSRF is parsed as well as matched**: decimal, hex, octal and short-form hosts
  (`2852039166`, `0x7f000001`, `0177.0.0.1`, `127.1`) and IPv6-mapped IPv4 are
  read as an HTTP client would and reported as `SSRF Obfuscated Address`.
- **`api_route_filtering` no longer hides SSRF, path traversal or file inclusion**
  on `/api/` routes (`never_suppress`). They are medium, so the default filter
  was silencing the attacks an API is most exposed to.
- **Injection in a parameter name** is detected. PHP rewrites spaces and dots in
  names, which broke the patterns.
- `scan.allowed_hosts` (off until set) reports an unexpected `Host` header.

#### Changed defaults you will notice

- `scan.oversized_level` is `medium` (was `low`). A published config keeps its own.
- `api_route_filtering` exempts SSRF, traversal and LFI (see above): expect
  rows for these on API routes that were silently dropped before.
- Plain-text and XML bodies, cookies, the Referer and uploads now produce rows.
  The older low-severity `SQL SELECT Query` pattern matches ordinary English
  ("select the best option from the list"), as it always has in a form field; it
  now applies to a `text/plain` body as well. See [Tuning](docs/tuning.md).
- One known false positive in the new signatures: `'quoted' --- dash` (a closing
  quote followed by three hyphens) reads as the attacker's `' -- -`.

#### Not done, on purpose

- A newline followed by a bare command word (`x\nid`) is not a signature: it
  matches ordinary prose. The existing `LF Injection` evasion still reports a
  raw newline injection.
- A cookie that *looks* like a Laravel-encrypted value is skipped, so a payload
  wrapped in a fake envelope is not scanned. The framework cannot decrypt it
  either, so it cannot reach the application through the encrypted-cookie path.
- An attacker who sends more small, suspicious fields than the budget holds can
  still push a payload past it. That costs a very large request, is reported as
  oversized, and is what the oversize *policy* in a later phase is for.

### Phase 2: rules with identities, and an anomaly score

Detection is unchanged. A differential scan of the Phase 1 code and this code over
8,716 strings (every string literal in the test suite, each scanned as a query
value, a body value and a bare payload, in all three modes) produced identical
results. What is new is that every match now has an identity, and every request
has a score. See [docs/rules.md](docs/rules.md).

- **Every pattern is a rule with a permanent id** (`Rule`, `RuleSet`,
  `RuleLoader`). The 77 built-in patterns moved from `PatternCatalogue` into
  `resources/rules/builtin.php`, in the same order, each with an explicit id,
  severity, paranoia level (1 precise to 4 noisy) and keyword category. The
  label stays as the rule's `name`, so stored rows, exclusions and the dashboard
  keep working. A test (`tests/Fixtures/rule-ids.php`) fails if an id is
  renumbered, renamed or removed.
- **Rules written in `custom_patterns`, regional packs and the prompt-injection
  pack are rules too**, in the older `regex => label` form, unchanged. Their id is
  derived from the regex (range 8000000+), so it is the same on every server.
- **Your own rule files:** `rules.paths` names directories whose `*.php` files
  return rules in the full form (`id`, `name`, `pattern`, `severity`, `paranoia`,
  `contexts`, `category`, `validator`, `tags`). A bad definition is skipped with a
  warning and never takes the others down; a bad *option* falls back to the default
  rather than narrowing the rule.
- **`rules.paranoia_level` and `rules.disabled`** (by id or name) switch rules off.
  The default level, `4`, runs everything, so nothing changes until you lower it.
- **An anomaly score per request** (`DecisionEngine`, `scoring.*`): the severity
  weights of what was found (high 5, medium 3, low 2), with a threshold of 5.
  It is computed before deduplication and before the logging floor, so a repeated
  attack scores on every request though it is logged once, and it counts only what
  survives your exclusions and `api_route_filtering`. Read it with
  `ThreatDetection::decisionFor($request)`. **Nothing acts on it yet.**
- **Detections record which rule fired**: new `rule_ids`, `anomaly_score` and
  `request_id` columns on the log table (migration
  `add_rule_columns_to_threat_logs_table`). The package works without the
  migration: it leaves those three columns out of what it writes until they exist,
  and never discards a detection because it was not run.
- **Exclusions can name a rule, a route and an expiry**
  (`add_scoping_to_threat_exclusion_rules`): exclude one rule instead of every
  rule that shares a label, only on one named route, until a date. An expired
  exclusion stops applying by itself. Every exclusion created or deleted is
  recorded in the new `threat_exclusion_audit` table. Exclusions by label keep
  working exactly as before.
- **New commands:** `threat-detection:rules` (list rules; `--id` for one in full)
  and `threat-detection:exclude` (create or list scoped exclusions).
- **`threat-detection:doctor`** reports a table without the new columns, exclusions
  that cannot be scoped, and rule files that name a directory that does not exist.

**Not built, on purpose.** The plan called for a compiled rule cache
(`firewall:cache`, like `config:cache`). Measured, building the catalogue takes
0.07 ms per process, so a cache would save nothing and add a way for stale data to
disagree with the config. If rule loading ever becomes expensive, it can be added then.

#### Upgrade notes

- Publish and run the two new migrations (`vendor:publish --tag=threat-detection-migrations`,
  then `migrate`). Until you do, `rule_ids`, `anomaly_score` and `request_id` are not stored.
- `PatternCatalogue::getValidatedCustomPatterns()` used to return `level => null` for a
  pattern with no level of its own; it now returns the severity it ends up with.
- `ExclusionRuleService::isExcluded()` takes two optional extra arguments (rule ids and a
  route-name callback). Existing calls are unaffected.
- Exclusions and the API route filter are now applied before the logging floor rather
  than after it. This changes nothing that is logged.

### Traffic statistics on MySQL and MariaDB

There is nothing to run for this. A table that exists stays as it is, and totals that were
saved are kept.

#### Fixed

- **Traffic statistics are saved on MySQL and MariaDB.** The running totals were stored under
  1970-01-01, and a `TIMESTAMP` there starts one second later, in UTC. Unless the time zone of
  the database was behind UTC, `threat-detection:rollup` failed with "Incorrect datetime value"
  for every minute with traffic and saved nothing, so the charts, the digest and the metrics
  endpoint had none to show. This needs a counter backend (Redis, Memcached or APCu): without
  one, traffic is not counted at all.
- **The totals stay where they are on older servers.** MySQL before 8 and MariaDB before 10.10
  change the first `TIMESTAMP` of a table to the current time whenever something else in the row
  changes. Every other minute the totals started again, and the old ones were counted as traffic.

#### Changed

- A new `threat_stats_minute` table has a `DATETIME` for the minute, which does not depend on the
  time zone of the database server.
- CI runs the tests that need such a server, on MySQL 8.4 and MariaDB 10.11. They were skipped
  there, so nobody saw this.

### Is it safe to turn blocking on?

#### Added

- **`threat-detection:ready`** goes through what `monitor` mode recorded in the last 7 days
  (`--days`), judges each request again by the settings in force now, and answers yes or not
  yet. Yes takes a firewall that was recording all that time, and nobody it would have refused
  who looks like a real visitor: somebody signed in, an ordinary browser on a page that exists,
  an app or a payment service that comes back another day, a row marked as a false positive. For
  each of those it prints the command that lets it through. It changes nothing. See
  [Enforcement](docs/enforcement.md#is-it-safe-to-turn-on).

#### Changed

- **Rows say who was signed in when `FirewallMiddleware` is global**, as the guide installs it.
  It runs before the session starts, so `user_id` was always empty. It is filled in after the
  response, for flagged requests only and without loading the user. A refused request has none.
- **In `monitor` mode, a request that would have been refused is recorded whatever its
  confidence.** Below the floor (`min_confidence`, or the mode's own) it was left out, so
  enforcement would have refused it without warning.
- **Rows for a rate limit, a login lock or a scanner say whether a browser sent the request**:
  their `payload`, which was empty, holds `Sec-Fetch-Site` or `Upgrade-Insecure-Requests` if one
  was sent.
- `threat_stats_minute` gets one row a day (`watching`) that shows the firewall was recording.
  The rollup does not delete it.

#### Fixed

- The guide said that a rate limit or a login lock can be excluded like a detection. That only
  keeps it out of the log; the numbers of the limit are what to change.

### Real visitors that enforce mode refused

Found in the log of a live site. Each has a test with the request, and one with the attack
the rule is there for.

#### Fixed

- **A form message with a line break is no longer refused.** A browser sends Enter as `%0D%0A`,
  which `CRLF Injection` and `LF Injection` took for an attack. In a form they now need a header
  to follow that belongs to response splitting or mail injection (`Set-Cookie:`, `Bcc:`,
  `Content-Type:` and the like). In a URL a line break is reported as before.
- **Accented letters and signs such as `£` are no longer refused.** JSON writes them as `\u00e9`,
  and `Unicode Escape Evasion` matched that. It now looks for escaped ASCII only.
- **Random ids are no longer taken for a web shell.** `Web Shell Signature` matched `c99`, `wso`
  and the like anywhere, so in links, cookies, ETags and trace ids. It now needs the start of a word
  and a shell or script file (`c99shell`, `wso2.5.php`, `r57.txt`), or `b374k`. The name of a shell
  alone (`?x=c99`) is not reported any more.
- **Crawlers are no longer recorded as `Command Chain Injection`.** That rule does not read the
  headers now, where `; ` is a separator. The rules that name a command still do.
- **No-break spaces are read as spaces**, so `UNION SELECT` spaced with them is found for what it is.

#### Changed

- The id of `Web Shell Signature` is now `8957373` (was `8801361`): it is derived from the pattern.
  An exclusion made with `--rule=8801361` no longer applies, and is not likely to be needed.
- The request corpora send a form as a browser does, encoded and with its length.

### Exclusions that last, and what enforce mode lets through

#### Security

- **Four rules for attacks that were recorded but not refused, or not seen**: a URL to the
  cloud metadata service (`Cloud Metadata Access`), `php://filter` and `expect://` in use
  (`PHP Stream Wrapper Abuse`), `pg_sleep` and Oracle's delays (`SQL Delay Function`), and
  `| whoami`, `; cat /etc/passwd` and the like (`RCE Chained Command`). All are high, so one is
  enough to refuse a request. Naming the address or the wrapper in a sentence is not refused.

#### Fixed

- **A false positive no longer comes back when its log row is purged.** `threat-detection:purge`
  removed the exclusions made from the rows it deleted, so with retention on, the firewall
  refused the same visitors again after 90 days. Exclusions now last until they are deleted or
  expire.
- **Ordinary code is no longer refused as Shellshock.** The rule matched `() {` anywhere, which is
  in most PHP and JavaScript functions. It now needs one that does not follow a name.
- **`date_to` without a time includes that day** in `GET /threats`. It was read as midnight.
- **CI runs every test that needs a database server.** The PostgreSQL tests had no job, and the
  user-key tests were not in the MySQL one. A test now fails if one is left out.

### Fixes from the security audit

Findings from an audit of the whole package before a live installation. Two defaults
change; see [UPGRADING.md](UPGRADING.md#from-1x-to-20).

#### Security

- **One exclusion no longer switches detection off on Laravel 13.** Exclusions were cached
  as objects, and Laravel 13 ships `cache.serializable_classes` as `false`, so they came
  back unreadable: marking a single false positive meant every later attack was served and
  not recorded. They are cached as plain arrays now.
- **An encoded path no longer gets around the login lock or a rate limit.** `/%6Cogin`
  reaches the login route but was not counted as a login. `limits.auth.paths` and a
  policy's `paths` are matched in both spellings, as `enforce_paths` already was.
- **`CF-Connecting-IP` is no longer believed by default.** A Cloudflare Worker in anyone's
  account can connect to an origin and put any address in it, to pass as a whitelisted
  visitor or get someone else banned. `THREAT_DETECTION_CLOUDFLARE` is now `false` unless
  set, and the new `THREAT_DETECTION_CLOUDFLARE_SECRET` ties the header to your own zone.
  The doctor, and the log, say when either is needed.
- **A banned or blocklisted address is refused on `skip_paths` too.** They skipped the ban
  check along with the scan.
- **Livewire and Filament requests are scanned.** `livewire/*` is no longer in the shipped
  `skip_paths`: every action on such a page is a request to `livewire/update`. The doctor
  reports any route that accepts a `POST` and is skipped.
- **Credentials are masked in bodies that were not parsed**: XML, JSON sent as text or with
  a syntax error, YAML, GraphQL and mislabelled form fields. Also in a document inside a
  value (a JSON string, an inline GraphQL query) and under a key that is a path, such as
  Livewire's `form.password`.
- **Credentials that percent-encoding hid are masked in the `url` column.**
  `?data={"password":"x"}`, or a redirect target with a password in its own query, was masked
  in the payload and kept in the URL beside it. Values encoded twice, and JSON sent under a
  form's content type, were kept in both.
- **Another site can no longer get your visitors banned.** Three attack URLs in `<img>` tags,
  or a page of broken links, banned whoever looked at them. Requests the browser marks as
  cross-site are counted apart and stop only that kind of request
  ([Enforcement](docs/enforcement.md#attacks-sent-through-somebody-elses-browser)).
- **A forged Googlebot is checked again in a long-lived process (Octane).** Once its failed
  check expired it was exempt from rate limits and scanner detection until the worker
  restarted.

#### Fixed

- **Bans, login protection, scanner detection and rate limits work on Laravel's default
  `database` cache, and on `file`.** They were silently off without Redis, Memcached or
  APCu. The flood check and the traffic statistics count every request and still need one
  of those.
- **A lock could outlast its time.** When a counter expired between two operations, Redis
  and the file cache created it again with no expiry.
- **A counter that cannot be read no longer costs the scan.** With the cache down, a login
  attempt was let through without being inspected.

### Phase 6: hardening and release

Two request corpora and a load test, and what they found. These changes are meant for
**2.0.0**; see [UPGRADING.md](UPGRADING.md#from-1x-to-20).

#### Added

- **An attack corpus** (`tests/Corpus/attacks`, 198 cases in YAML): real requests sent
  through `FirewallMiddleware` in enforce mode with the shipped defaults, covering
  **every rule id** and G1 to G14 from the architecture review. A new rule without a
  case fails the build; the few ids no single request can show are listed with the
  reason and the test that covers them.
- **A legitimate-traffic corpus** (`tests/Corpus/legitimate`, 37 cases): logins,
  checkouts, JSON APIs, webhooks, uploads, Livewire and Inertia requests, a crawler, and
  content that looks like an attack (an SQL tutorial, a quoted `<script>` tag, a relative
  link). None may be refused, and none may match a rule unless the case says why.
- **A load test** (`bench/loadtest`, `composer loadtest`): a minimal Laravel 12
  application served by a real server, measured off, in monitor and in enforce mode,
  interleaved, with the firewall's own time taken from inside the server. It checks the
  server can reach its database first. See [docs/performance.md](docs/performance.md).
- **`rules.cache`**: the built rule set is kept as a PHP file for OPcache, named after a
  hash of everything that goes into it, so it never needs clearing.
- **`threat-detection:edge-sync --remove-all`**, to take this package's entries off the
  Cloudflare list when you stop syncing.
- Documentation: [Behind Cloudflare, on Apache](docs/cloudflare-apache.md),
  [Performance](docs/performance.md), the corpus format
  ([tests/Corpus/README.md](tests/Corpus/README.md)), and an UPGRADING section for 2.0.

#### Fixed: what the attack corpus found

- **25 rules could not fire in the default mode.** A segment was scanned only if it held
  a "suspicious character"; text with a rule's own keyword but no quote or bracket
  (`allow_url_include=1`, `api_key=...`, `nc -lvp 4444`, `GROUP BY id HAVING 1=1`) was
  skipped. Some category keyword lists did not cover their own rules (a superglobal called as a function,
  `/dev/tcp`, `fromCharCode`, `python-requests`). And every segment reaches the rules as
  JSON, so a double quote inside a value arrived as `\"` and the PHP object
  deserialisation rule (paranoia 1, high) could never match a real request. A
  segment is now scanned when it carries a rule keyword (file names excepted, which are
  ordinary text), the keyword lists were completed, stream wrappers (`php://`, `zip://`)
  count as suspicious, and normalisation reads `\"` as a quote.
- Two shipped rules still cannot fire, and are documented rather than removed (their ids
  are permanent): `Encoded XSS Detected` (normalisation decodes `%3C` first; the decoded
  tag is caught) and `API High Limit Request` (it needs the path and the query in one
  string). `API User Enumeration` fires only with `api_route_filtering` off.

#### Fixed: what the legitimate corpus found

- **A credential in a request no longer refuses it on its own.** A sentence containing
  `password=...` was refused in enforce mode, and so would an API client sending
  `?access_token=`. The `token` rules (passwords, API keys, tokens, session ids) record
  and score as before, but count towards a refusal only alongside an attack, as
  scanner User-Agents already did.

#### Fixed: what the load test found

- **The rules were rebuilt on every request.** Under PHP-FPM or mod_php every request
  starts with no PHP state, and building about 150 rules took 1 to 3 ms. The Phase 2
  decision not to cache them was based on a measurement in one warm process, which
  cannot see this. Now cached (above), and the build itself reads its settings once.
- **A refused request waited for its database write.** High-severity rows are written
  before the application runs, in case the request kills the process; a refused request
  never reaches the application, so its row is now written after the response.
- **A ban list the cache could not store was read from the database on every request**,
  without a word. It is now said, once an hour.
- **A refused request still waited for the database and the log.** Profiled on Apache with
  PHP-FPM and MySQL, a refusal cost 4.5 to 5 ms at p50. The rule-column check opened a
  database connection although the write was deferred (3.2 ms), the "Threat Detected"
  line was written to `laravel.log` first (0.75 ms), the session guard was built to find
  no user (0.4 ms) and the JSON response started the view engine (0.5 ms). Each now
  happens when the row is written, or not at all; a refusal costs 2.1 to 2.2 ms. A user
  already on the guard (a login, `actingAs`, `onceBasic`) is still recorded.
- **"Once" warnings were written on every request** under PHP-FPM, for the same reason:
  a static flag lasts one request. A lasting problem (no counter backend, an unreadable
  ban list, a bad setting) now logs once an hour, using the cache, and once per process
  when the cache is the problem. Without Redis or APCu the no-counter warning used to be
  written on every request.
- On Apache with PHP-FPM 8.4 and OPcache, building the rules had taken 1.3 to 3.3 ms of
  every request; a clean request in enforce mode now costs about 1.4 ms at p50 in all
  (see [docs/performance.md](docs/performance.md)).

#### Hardening

- Usernames and request fields in counter keys are keyed with the application key
  (HMAC), so a cache dump cannot be matched against a list of emails. Existing login
  locks and per-field rate-limit counts start again after upgrading.

#### Not met, and not done

- **The latency budget at p99 for a clean request.** On Apache with PHP-FPM and MySQL a
  clean request costs 1.3 to 1.6 ms at p50 (inside the budget) and 3.4 to 4.7 ms at p99
  (outside it). A refused one costs 2.1 to 2.2 ms at p50 and 4.3 to 5.4 ms at p99, about
  on its 5 ms line. The gate is the load test's exit code.
- The load test ran on Apache with PHP-FPM 8.4 and MariaDB, and on PHP's built-in server,
  both on a desktop machine. Not on a dedicated server, not with Redis.
- The corpus uses its own YAML format in the style of go-ftw; it is not go-ftw compatible.
- Still not built from earlier phases: a database counter store (0.6), a compiled settings
  object beyond the rule cache (0.7), comparing an upload's declared type with its
  contents (1.5), an exclusion `target` (2.5), a configurable severity for a pattern that
  fails to run (3.6), the `Lockout` event (4.2), statistics by address and route (5.1),
  and a top-actors list on the live panel (5.2; the page's existing sections show top
  addresses).

### Fixes from the review of Phases 0 to 5

- **An address was banned again and again.** Each PHP worker keeps its own copy of the ban
  list for up to five seconds, so after one worker banned an address the others kept striking
  it, and each strike past the threshold made another ban. One burst made fifty: the next ban
  was escalated straight to the maximum, every ban sent an alert, and the fifty used up the
  breaker that limits bans to 50 in ten minutes, so **automatic bans stopped for everyone**.
  The escalator now checks the database for a ban in force and takes a short claim before it
  bans, and neither counts towards the breaker.
- **A rate limit or login lock could refuse every visitor.** Bans have always refused to act on
  a private, reserved or Cloudflare edge address, because behind a proxy that is not trusted it
  is everybody's address. Rate limits and login locks did not. Now a breach counted by address,
  on such an address, is recorded as `would_block` and the request let through, with a warning
  that says what to fix. Limits counted by user or by field are unchanged. `firewall.bans.allow_private`
  covers an intranet application. `LoginAbuseDetected::$enforced` is `false` in that case.
- **A client changing its IPv6 address on every request was logged on every request.** The
  five-minute deduplication keyed on the full address; it now keys on the /64, like every
  other counter. The dedup key is also prefixed `threat-detection:logged:` (it was
  `threat_logged:`), so it cannot collide with the application's keys. After upgrading, each
  attack may be recorded once more while the old marks expire.
- **Encoding-evasion hits never reached the statistics.** Their ids (900001 to 900006) were
  counted but not read by the rollup, so they were missing from the top rules and the metrics.
- **Documentation:** `docs/security-model.md` no longer says the package only logs, and
  [What leaves your server](docs/privacy-and-redaction.md#what-leaves-your-server) lists the
  webhook, mail, the Cloudflare sync and crawler DNS lookups.

### Phase 5: live monitoring and alerting

Nothing here changes what is refused. It shows what the firewall is doing, and tells a person when
it needs one. Every part is optional and fails quietly. See [docs/monitoring.md](docs/monitoring.md).

#### Added

- **Traffic statistics.** `FirewallMiddleware` counts requests, detections, refusals, bans, limits and
  would-refuse (monitor mode), and each rule that fired, in the counter backend and *after the response*.
  `threat-detection:rollup` (scheduled every minute) writes finished minutes to the new
  `threat_stats_minute` table. It is idempotent, catches up after a gap of up to fourteen minutes, and
  keeps 30 days (`stats.retention_days`). New migration: `create_threat_stats_minute_table`.
- **A live Firewall section on the dashboard**: the mode in effect, the last hour, a 24-hour chart, active
  bans, the rules firing most, and a feed of detections that polls every three seconds, answers `304`
  when nothing is new, and stops while the tab is hidden. *Unban* and *Pause enforcement* are there for
  `manageThreatDetection`, behind a confirmation. Endpoints: `GET /firewall`, `/events`, `/stats/traffic`
  and `POST /bans/lift`, `/enforcement`.
- **Alerts** for bans and login attacks (and, off by default, every high-severity detection) to Slack, a
  **signed webhook** (`X-Threat-Detection-Signature`, HMAC-SHA256 over the timestamp and body, with
  `WebhookChannel::verify()` for a Laravel receiver) and mail. They are sent after the response or from the
  queue, throttled per channel and kind with one "held back" notice, carry no payload or username, and a
  failing channel is logged without its URL and skipped.
- **`threat-detection:digest`**: an hourly summary (when `THREAT_DETECTION_DIGEST=true`) that says nothing
  when nothing happened.
- **`threat-detection:edge-sync`**: copies bans of an hour or more to a Cloudflare IP List by *reconciling*
  the list with the ban table every five minutes (off by default). It only ever removes entries it added,
  never sends private addresses or Cloudflare's own, refuses to remove most of the list in one go, and
  makes one change per run because Cloudflare allows one at a time.
- **A Prometheus endpoint** (off by default; needs a bearer token; optional address allowlist): totals,
  the twenty most frequent rules, active bans, mode and the age of the last rollup. No address, path or
  username is ever a label.
- `threat-detection:doctor` checks all of the above, including a scheduler that has stopped.

#### Changed

- The Slack alert for a high-severity detection is unchanged. Slack now also receives ban and login-attack
  alerts, but only if `notifications.enabled` is true, as before.
- `Findings::ids()` and `Findings::nameFor()` were added so statistics can name the findings that are not rules.
- The dashboard stylesheet gained nine utility classes by hand (`mt-2`, `-mt-4`, `mt-6`, `pb-3`, `pb-5`, `px-5`,
  `min-w-0`, `w-14`, `normal-case`), identical to what Tailwind 3.4 emits. The next rebuild
  of `styles.css` will include them anyway.

#### Deliberately not done

- *A database write per request for statistics.* Counters and a scheduled rollup instead: the request
  never waits for the database, at the price of up to a minute of delay.
- *Pushing every ban to Cloudflare as it happens.* A missed event would leave the edge wrong until someone
  noticed; reconciling repairs itself.
- *Alerting on every detection by default.* A public site gets thousands an hour.

#### Upgrade notes

- Publish and run the new migration for charts: `php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate`.
  Without it nothing breaks; the charts stay empty and `threat-detection:doctor` says why.
- Make sure the scheduler runs (`schedule:run` every minute). The rollup, digest and Cloudflare sync are
  scheduled tasks.
- The package now serves 21 endpoints (5 more: three reads and two writes that need `manageThreatDetection`). A test of your own that counts them will need updating.
- Alerts need a channel: `THREAT_DETECTION_ALERT_WEBHOOK` (and a secret), `THREAT_DETECTION_ALERT_MAIL`, or the
  Slack webhook with notifications on. With none, nothing is sent.

### Phase 4: limits and automated abuse

Acts only in `enforce` mode; in `monitor` it records the same things as `would_block`. All of
it needs a counter backend, and none of it changes anything unless the firewall is
enforcing. See [docs/rate-limiting.md](docs/rate-limiting.md).

- **Rate-limit policies** (`limits.policies`): `limit` per `per` seconds, counted by address
  (IPv6 by /64, the address behind Cloudflare), signed-in user, or any request field, or a
  combination. A **sliding** window, so a client cannot send a full allowance either side of
  a boundary, and a `Retry-After` that is computed from the count and tested to be true.
  Global policies run in `FirewallMiddleware` *before* the request is scanned, so a flood
  does not cost a pass through the rules; per-user ones are applied by the
  `threat-detection.limit:<policy>` route middleware, where the user is known. A guest is
  counted by address, not as one shared "nobody".
- **Login protection** from Laravel's own `Failed` and `Login` events. Counts failures only,
  and a success clears them. Brute force (one address, one username) locks that address out of
  that username; **credential stuffing** (one address, many usernames, none failing twice, which
  a per-pair count never sees) locks the address out of logging in and earns a ban strike; a
  **distributed** attack on one account (many addresses, one username) is recorded and announced
  (`LoginAbuseDetected`) but locks nobody, since locking the account would let an attacker lock
  out its owner. Usernames are hashed in the counter backend and never stored in the log.
- **Scanner bans**: a run of 404s (counted on the *response*) or of probe-list paths bans the
  address, through the same safeguards as every automatic ban.
- **Search-engine crawlers are verified, not trusted**: a client claiming to be Googlebot,
  Bingbot, Applebot, YandexBot or Baiduspider is checked by reverse then forward DNS, cached
  (a day verified, an hour failed), and a verified one is exempt from rate limits and scanner
  bans (and only those; never from an attack in the request). The lookup is never in the request
  path, runs once per address after the response, and is bounded to 30 a minute: a lookup holds a
  worker for as long as the resolver takes and an attacker runs the DNS for their own addresses.
- **A User-Agent can no longer refuse a request alone.** Low and medium user-agent findings
  (scripted clients, headless browsers, crawlers) are still recorded and scored, but count towards
  a *block* only when something else already does. A declared attack tool (`sqlmap`, `nikto`) is
  high and still blocks.
- **Recorded like everything else**: `Rate Limit Exceeded`, `Login Locked`, `Brute Force Login
  Attempt`, `Credential Stuffing`, `Distributed Login Attack` and `Scanner Behaviour`, as
  `[limits] …` rows with their own rule ids (910050 to 910055), exclusions, alerts and
  deduplication. `action_taken` says what actually happened: a scanner a safeguard would not
  ban is `logged`, not `blocked`. New events: `RateLimited`, `LoginAbuseDetected`.
- **`threat-detection:unlock`** lifts a failed-login lock for a customer who has been caught in
  one, and the doctor warns when `limits.auth.paths` matches no `POST` route, which is what a
  custom login URL looks like when the protection has not been told about it.
- `CounterStore` gained `forget()`.

**Two bugs found by the tests, worth knowing about because they are the shape of bug this
phase is prone to.** The login listener runs inside Laravel's authentication; a dependency that
could not be built failed while the container made the listener, outside every guard, and broke
the login with a 500. It now builds nothing in its constructor. And a stuffing attack was
being recorded as a brute-force one (a mislabelled key), which also meant it earned no ban
strike; the lock itself had worked, so only the test that asserted the *label* caught it.

**Deviations from the plan.**

- *Turnstile / challenge action* is not built. It needs an external service, a challenge page and
  a verified-visitor cookie, which is its own feature and its own attack surface.
- *Response escalation* is lock, then ban strike, then the existing Slack alert for high findings;
  there is no separate notification channel for abuse.
- *A token bucket* is not offered alongside the sliding window: for the cases here it behaves the
  same, and two algorithms is two things to explain and get wrong.

#### Upgrade notes

- Nothing acts until you are in `enforce` mode. In `monitor`, watch for `[limits]` rows with
  `would_block` first.
- **Tell it where your login is.** `limits.auth.paths` defaults to `login`. `threat-detection:doctor`
  says when that matches no `POST` route.
- An office or school behind one address can trip the stuffing lock together after a mass password
  expiry. `threat-detection:unlock --ip=` lifts it, and it ends by itself after five minutes.
- Defaults: 5 failures per (address, username), 10 usernames per address, 30 404s a minute, 5 probes in
  5 minutes. Raise them for a site with a large shared NAT.
- Rows from user-agent findings are unchanged. What changed is that they no longer cause a refusal alone.

### Phase 3: enforcement (opt-in)

**Nothing changes unless you ask.** The default mode is `monitor`, and the existing
`ThreatDetectionMiddleware` is untouched: it still never blocks, filters or modifies a
request. Enforcement is a second middleware, `FirewallMiddleware`, that you register
in its place. See [docs/enforcement.md](docs/enforcement.md).

- **`FirewallMiddleware`** does everything the old middleware does, in the same order,
  and then makes a decision. `THREAT_DETECTION_FIREWALL` is `off`, `monitor` (default)
  or `enforce`. In `monitor`, nothing is refused and rows that *would* have been say
  `action_taken = would_block`, so you can see what enforcement would do to your real
  traffic before it does it to anyone. In `enforce`, a request that reaches the threshold
  is refused.
- **Recording is wide, blocking is narrow.** Only rules at or below
  `firewall.paranoia_level` (default `2`) count towards a *block*; every rule still
  counts towards the recorded score. The noisy, prose-prone rules are logged and can
  never refuse anyone. `Decision::shouldBlock()` is that narrower test;
  `exceedsThreshold()` is the full score.
- **A refused client sees a reference number and nothing else** (page or JSON, your own
  view if you name one), also in `X-Firewall-Request-Id`: never the rule, the score or
  the payload. A refused request is **always written down**, past the logging floor and
  the five-minute deduplication, so the reference always leads to a row.
- **Bans** (`threat_bans`, `BanStore`, `Escalator`): three refusals in ten minutes ban an
  address for 15 minutes, doubled for each ban in the last 30 days, capped at 24 hours.
  A banned address costs one cached lookup, with no scanning. IPv6 clients are banned by
  their /64. Manual bans by address or CIDR range.
- **An automatic ban never makes a mistake it cannot see coming:** it refuses to ban a
  private or reserved address (an untrusted load balancer would put your whole site in
  that range), a Cloudflare edge address, or a whitelisted one; it stops at 50 bans in
  ten minutes and says why; it stops at `max_active`.
- **Fails open.** Anything that goes wrong inside the firewall lets the request through
  and is logged. A broken log table does not stop an attack being refused; an unreadable
  ban list uses the last one that could be read; a block page that cannot be rendered
  falls back to plain text. The firewall's own parts are resolved inside the guarded
  section, so one that cannot be built is a served request, not a 500.
- **The emergency stop:** `threat-detection:enforcement pause --for=2h`. Detection and
  recording go on; requests just stop being refused. Shared through the cache so every
  server stops at once, expiring so it cannot be forgotten, and engaged automatically if
  the cache cannot be read.
- **Whitelists:** `whitelisted_ips` still means "not looked at" by default. With
  `THREAT_DETECTION_WHITELIST_MODE=inspect` they are inspected and recorded but never
  refused. `THREAT_DETECTION_BYPASS_IPS` skips an address entirely in either mode.
- **Path-based rollout:** `enforce_paths` (in `monitor`) and `monitor_paths` (in `enforce`).
  `monitor_paths` is matched on the raw path, so an encoded path can never talk its way
  out of enforcement.
- **New commands:** `threat-detection:enforcement`, `:ban`, `:unban`, `:bans`.
  `threat-detection:doctor` fails when `enforce` is set but `FirewallMiddleware` is not the
  registered middleware (the case where a site believes it is protected and is not), and
  warns about a pause, `TrustProxies` at `*`, a missing counter backend or ban table, the
  firewall registered before `TrustProxies`, and both middlewares registered.
  `threat-detection:purge` now also forgets bans that ended before the cutoff.
- **Events:** `RequestBlocked` (every refusal, with the reason: `score`, `ban`,
  `blocklist`) and `IpBanned`.
- The documentation no longer says the package can never block: it says what is true, which
  is that it does not unless you switch enforcement on.

**Deviations from the plan, and why.**

- *Per-route overrides* (`firewall:enforce` / `firewall:monitor` route middleware) are not
  built. The firewall is global middleware and runs before the router has chosen a route,
  so it cannot see one. Path lists do the same job and work before routing.
- *`whitelisted_ips` becoming "inspect, never block" by default* is not done: it would
  start recording addresses that have always been silently skipped, on every install. It
  is the `inspect` option instead.
- *Oversize policy* (refusing a body that could not be fully inspected) is not built: a
  legitimate large upload is indistinguishable from padding by size alone, so refusing on
  it would turn away real users. An oversized request is still reported and scored.
- *`allow` command:* the allowlist is `whitelisted_ips` / `bypass_ips` in config, which is
  where an allowlist belongs.

#### Upgrade notes

- To enforce: register `FirewallMiddleware` instead of `ThreatDetectionMiddleware` (with
  `append`), run the new `create_threat_bans_table` migration, run `threat-detection:doctor`,
  and leave `THREAT_DETECTION_FIREWALL=monitor` until `action_taken = would_block` shows
  nothing you would not want refused.
- Rows written by `FirewallMiddleware` set `action_taken` to `would_block` or `blocked` where
  they used to say `logged`. Anything that filters on `logged` should expect the others.
- `ThreatDetectionMiddleware::inspect()` is `protected` (it was `private`) and its steps are
  separate methods, so a subclass can reuse them. Behaviour is unchanged.

### Upgrade notes (earlier phases)

- Flood detection may start logging `[ddos] Excessive Requests` on installs
  where it was silently off, if APCu is available. Set
  `THREAT_DETECTION_COUNTER_DRIVER=none` to keep it off.
- Code that calls `ThreatDetectionMiddleware::handle()` by hand (a test of
  yours) will not see a medium or low row until the application terminates:
  call `$this->app->terminate()`, or set `THREAT_DETECTION_DEFER_WRITES=false`.
- Tests that pre-seed the flood counter with `Cache::put('ddos:<ip>', …)` need
  the key `threat-detection:counter:ddos:<ip>`.

## [1.0.0] - 2026-12-18

First release of this fork. It starts from upstream `jayanta/laravel-threat-detection`
1.9.0 (plus its later README commits) and was reviewed line by line. Coming
from the original? See [UPGRADING.md](UPGRADING.md).

### Security

- **Detection can no longer be bypassed by padding a request.** Query, body and
  header data was cut at its first 8,000 bytes before scanning, so 8 KB of
  filler in front of a payload moved it out of sight and nothing was logged.
  Each segment is now scanned in overlapping windows (8 windows of 8 KB by
  default, `scan.*` in the config), and a segment larger than that budget is
  reported as `Oversized Request Segment` instead of passing in silence.
- **The dashboard and API are denied by default outside `local`.** Access is now
  decided by two Gates, `viewThreatDetection` and `manageThreatDetection`, which
  you define in your application. Until you do, they allow the `local`
  environment only. Previously the default `guard` was `none`, so any logged-in
  user could read attacker IPs and payloads.
- **The dashboard no longer loads anything from a CDN.** Alpine.js and Chart.js
  are served by the package (see `THIRD_PARTY_NOTICES.md`), and the
  Content-Security-Policy names no external host.

### Fixed

- **A signed-in user with a UUID or ULID key lost every detection in the
  request.** `user_id` was an unsigned integer column, and a strict MySQL or
  PostgreSQL server refuses a string in one. Every detection in a request is
  written in one batch, so a single attack by such a user discarded all of that
  request's rows, and the middleware swallowed the exception to stay passive:
  an empty dashboard that looked like "no attacks". `user_id` and
  `created_by_user_id` are now `string(64)` columns, an identifier that cannot
  fit is dropped instead of costing the row, and marking a false positive as
  such a user no longer throws a `TypeError`. Reproduced and verified on a
  strict MariaDB server.
- **Probes were missed by the documented install.** Middleware in the `web`
  group only runs once the router has matched a route, so a request for
  `/.env` or `/wp-admin`, which is a 404 on the application, never reached it.
  The install instructions now register the middleware globally, and
  `threat-detection:doctor` warns when it is not (and no fallback route carries
  it). The trade-off is documented: global middleware runs before the session
  starts, so rows carry no signed-in user.
- **The dashboard's "Mutation chains" panel rendered nothing when it had data.**
  One injection can match more than one label, the API returns a row per label,
  and the panel keyed its rows by actor and fingerprint only. Alpine refuses to
  render an `x-for` with duplicate keys. The adaptive panels are keyed by
  position.
- **The dashboard showed no data on an application without Sanctum.** It called
  routes in Laravel's stateless `api` group, which cannot read the session
  cookie the page was opened with, so every request returned 401. Its data is
  now served from under the dashboard's own path, in the `web` group.
- Dashboard script URLs no longer end in `.js`, which PHP's built-in server and
  common nginx rules answer with a 404 without reaching Laravel.
- `threat-detection:doctor` told people to set `CACHE_DRIVER`; Laravel 11 and
  later read `CACHE_STORE`.
- `json_encode()` can return false, and a false segment was skipped by the
  scan, so an input that made encoding fail would have hidden its payload.

### Changed

- Package renamed to `dhanush167/laravel-threat-detection`, PHP namespace to
  `Dhanush167\ThreatDetection`. The classes, commands, tables and
  `THREAT_DETECTION_*` environment variables are otherwise unchanged.
- **The REST API is off by default** (`THREAT_DETECTION_API=true` to enable). The
  dashboard does not use it.
- **Retention is on by default**: threat logs older than 90 days are purged
  nightly (needs the Laravel scheduler). `THREAT_DETECTION_RETENTION=false`
  keeps everything.
- `api.middleware` defaults to `['api']`. Add `auth:sanctum` (or your own) so
  your gate can see who is calling.
- `threat-detection:doctor` reports gates left at their defaults, an API with
  nothing that identifies the caller, and middleware that is not global.
- **Indian personal-data patterns (Aadhaar, PAN, mobile, bank account, IFSC) are
  an opt-in pack**, `THREAT_DETECTION_PII_INDIA=true`, instead of on for
  everyone. Same patterns, severities and Verhoeff check; while the pack is on
  its labels are redacted from stored payloads. An identifier is only
  meaningful where it is issued, and a ten-digit run is an order id in most
  places. `home_country` is unset by default (nothing is flagged foreign).
- `add_confidence_to_threat_logs_table` is folded into the create migration.
- **Laravel 12 and 13 only** (PHP 8.2+, Laravel 13 needs 8.3+). Laravel 10 and 11
  no longer receive security patches, and Composer refuses to install any
  release of either. `illuminate/notifications` is no longer required.
- **Slack alerts are always a plain webhook POST** to `notifications.slack_webhook`.
  The "use Laravel's Slack channel when installed" branch relied on a class that
  only Laravel 10 shipped, so it could never run on a supported version, and is
  gone along with `toSlack()` and the Slack-channel suggestion.
- **Documentation rewritten from the code.** The README is a short guide, and
  the reference moved to `docs/` (configuration, detection, tuning, dashboard
  and API, operations, privacy, AI threats, security model). A test checks every
  environment variable, command, route and link in it against the code. The
  README's install steps were followed literally in a fresh Laravel 12
  application.
- **Research citations were checked against their sources.** All fourteen arXiv
  identifiers resolve to the papers named. Figures and quotations that the
  papers' abstracts do not support were removed or reworded in the docs and in
  code comments, and the claims kept are the ones that could be confirmed.
- `ReadmeNoiseFloorTest` is `NoiseFloorTableTest` and reads `docs/tuning.md`,
  where the measured false-positive table now lives.
- The dashboard screenshot and social preview are regenerated from this
  version, with real detections produced by real requests.

### Removed

- The `guard`, `write_guard`, `role` and `allowed_ips` settings of `dashboard`
  and `api`, the `THREAT_DETECTION_*_GUARD`, `_ROLE`, `_IPS` and `_WRITE_GUARD`
  variables, the `hasRole()` requirement, and the `threat-dashboard-auth`
  middleware alias (replaced by `threat-detection.authorize`). Use the gates.
- The Sanctum-absent fallback to `auth`.
- The integration with `jayanta/laravel-ai-guard`, which only worked with that
  one package: its events, the identity terms of the actor score, the
  `ai_guard` config block, its Doctor check and its dashboard badges.
- Upgrade paths for a package that has no earlier versions: the shim that
  re-added options to configs published before 1.9.0, and the queued-job
  fallback that read a webhook URL out of the job payload.
- Code that existed for Laravel 10 and 11: the doctor's framework-support check
  and its list of end-of-life majors, version guards in the middleware and in
  tests, and comments describing behaviour of releases this package does not
  support.
- `docs/security-standards-gap-analysis.md`, a research note written against
  upstream 1.2.0 whose "missing" list described gaps long since closed, and
  `art/demo.gif`, a recording of the old interface. Both remain in the upstream
  repository and in this one's history.

### Internal

- `ThreatDetectionService` (2,960 lines) is split into focused classes under
  `Detection\`: `PatternCatalogue`, `PatternMatcher`, `PayloadBuilder`,
  `Normalizer`, `ScanWindows`, `Redactor`, `ThreatRecorder`, `DdosMonitor` and
  `UserAgentClassifier`. The service is a 580-line orchestrator, and
  `detectAndLogFromRequest()`, `detectThreatPatterns()`,
  `detectThreatPatternsWithContext()`, `isWhitelisted()` and the other public
  methods keep their signatures, so the facade and callers are unchanged.
- The two export commands share a `BuildsBlocklists` trait, and Slack alerts go
  through one `ThreatAlertSlack::send()`.
- A test fails if the pattern catalogue's three tables (patterns, categories,
  keywords) disagree.
- PHPStan runs at **level 8 with no baseline** (it was level 5 with a baseline).
- CI has no leg that is allowed to fail. The 19 MySQL strict-mode tests and the
  PostgreSQL tests run in their own jobs and fail the build if they skip.
- Config docblocks sit above the keys they describe (three had drifted onto the
  wrong ones), as do the comments the refactor had separated from their code.
- Internal audit tags and references to an unpublished audit document are gone
  from comments; the explanations stay.

[Unreleased]: https://github.com/dhanush167/laravel-rampart/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/dhanush167/laravel-rampart/releases/tag/v1.0.0
