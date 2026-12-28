# Laravel Threat Detection → Application-Layer WAF

**Architecture review, roadmap and implementation plan**
Reviewed: `main` @ `5b55a03`, 18 Dec 2026. Status: **carried out. Phases 0 to 6 are in the code.**

> This is the review as it was written, before any of the work. "Today", "does not
> have" and the findings below describe the package at that commit, not as it is now,
> and file and line references are to that commit too. Not every proposal was built as
> written: [CHANGELOG.md](CHANGELOG.md) says what each phase delivered and what was
> left out. For how enforcement works now, see [docs/enforcement.md](docs/enforcement.md).

---

## 0. Executive summary

This package is a well-engineered **passive IDS**. It is not a WAF. The README says so
("it never blocks, filters or modifies a request"), and the code is built around that:
the middleware catches every error and always calls `$next($request)`
(`src/Http/Middleware/ThreatDetectionMiddleware.php:38-50`).

What it already does well, and what the WAF should keep:

- A thorough, well-tested detection pipeline: about 150 patterns, normalisation that
  repeats until the input stops changing, windowed scanning, and a PCRE failure reported
  as a detection rather than passed silently.
- Careful defaults: dashboard gates closed by default, credentials redacted, CSV, log
  and LLM injection hardening, bounded API inputs.
- More than 100 test files, PHPStan level 8, and a `doctor` command.

To become a production WAF it needs four things it does not have:

1. **An enforcement layer.** A decision engine, block responses, bans, and a
   monitor-or-enforce switch.
2. **Trustworthy client identity.** Behind Cloudflare, a wrong IP means banning
   Cloudflare's edge (and so everyone), or letting attackers spoof into the whitelist.
3. **A working rate-limit and state backend on your infrastructure.** With MySQL and
   Apache and no Redis, flood detection is **switched off** today
   (`src/Detection/DdosMonitor.php:136-144`).
4. **Closed coverage gaps.** A harness run against the real middleware (section 2.2)
   confirmed that cookies, XML and text bodies, file uploads, MySQL versioned comments,
   boolean SQLi, padded bodies and medium-severity attacks on `/api/*` all go
   undetected.

The recommended path keeps the existing detection core and adds the enforcement,
state and rule layers around it. **Monitor mode, which is today's behaviour, stays the
default**, so upgrading never starts blocking traffic by surprise.

---

## 1. What exists today

```
Request ─► ThreatDetectionMiddleware (global, appended)
            ├─ enabled / environment / whitelist / only_paths / skip_paths
            ├─ ProbeDetectorService        (known recon paths)
            └─ ThreatDetectionService::detectAndLogFromRequest
                 ├─ DdosMonitor             (cache counter per IP; off on file/database cache)
                 ├─ UserAgentClassifier     (scanner / bot UA)
                 ├─ PayloadBuilder          (path, query, body, headers, raw → JSON segments)
                 ├─ PatternMatcher          (windows → prescreen → Normalizer → regex)
                 ├─ ConfidenceScorer        (additive 0-100 heuristic)
                 ├─ min-confidence gate, api_route_filtering, content_paths, exclusions, 5-min dedup
                 └─ ThreatRecorder          (sync DB insert or queue; sync Slack)
          ─► $next($request)   ← always, whatever was found

Offline: correlation service, actor risk score, enrich (geo), exports (fail2ban/nginx/apache),
         purge, stats, doctor, dashboard (Blade + Alpine + Chart.js) and REST API.
```

Measured cost of the pattern scan alone (PHP 8.4, PCRE JIT, 300 iterations, harness in
the session scratchpad):

| Request | Scan time |
|---|---|
| Clean GET, small query | 0.12 ms |
| Clean 4 KB JSON body | 0.33 ms |
| SQLi in query | 0.19 ms |
| Clean 60 KB text body | 5.1 ms |

The detection core is fast enough for inline use. Most of the latency risk is around
it (section 2.4).

---

## 2. Architecture review findings

Severity reflects impact **once the package is used as a WAF**.
Critical: must fix before enforcement. High: material gap. Medium: should fix. Low: polish.

### 2.1 Architectural limitations

| # | Sev | Finding | Evidence |
|---|---|---|---|
| A1 | Critical | **No enforcement path.** There is no decision object, no block response, no ban store, and no monitor/enforce mode. Blocking is left to a recipe in the docs that covers only the static denylist and the flood counter, never pattern hits. | `ThreatDetectionMiddleware.php:38-50`, `docs/operations.md` "Acting on the data" |
| A2 | Critical | **Rate and flood state does not work on MySQL + Apache.** `DdosMonitor` disables itself on `file`, `database` and `null` cache. It also checks the store *name* (`cache.default`), not the driver, so a store called `default` that uses the file driver is not caught, and a Redis store with an unusual name is fine only by luck. | `DdosMonitor.php:136-137` |
| A3 | High | **Scoring cannot drive decisions.** `ConfidenceScorer` adds +20 base, +15 per extra match (capped at 3), +15 if any is high, +10 for context and +25 for a tool UA. A request with four trivial low matches scores the same as one with four high ones. Severity comes from **substring matching on label text** (`'Config'`, `'Session'`, `'Encoding'`), so renaming a label changes its severity. | `ConfidenceScorer.php`, `config/threat-detection.php:465-468` |
| A4 | High | **Rules have no identity.** Rules are `regex => label` strings with no stable ID, no target list, no transform list, no paranoia level and no per-rule action. Exclusions and stored rows key on the label text, so rules cannot be versioned, tuned or switched off individually and safely. | `PatternCatalogue.php`, `ExclusionRuleService.php:268-273` |
| A5 | High | **Logging and alerting are synchronous in the request path.** The queue is off by default, so every detection does an inline `INSERT`. With notifications on, `Http::post()` to Slack runs inline **with no timeout**: the Laravel HTTP client default is 30 s. A botnet spreading high-severity payloads across many IPs gets past the per-IP dedup and turns your Slack webhook into a latency amplifier. | `ThreatRecorder.php:378-411`, `ThreatAlertSlack.php:28` |
| A6 | High | **Not real-time.** The dashboard fetches once on load and has no polling or streaming. `threat_logs.created_at` has **no index**, yet every time-window query (live-count, timeline, purge, correlation) filters on it. Under attack, when the table grows fastest, the dashboard and the purge slow down the most. | `resources/views/dashboard.blade.php:414`, `create_threat_logs_table.php.stub:36` |
| A7 | Medium | **Single phase, before the session.** As global middleware it runs before the session, so it cannot see the user, cannot do per-user limits, and cannot tell a brute-force login apart from a normal one. As group middleware it misses probes for unrouted paths. The WAF needs both phases (section 3). | README "Global is deliberate" |
| A8 | Medium | **Hard-wired construction and static state.** `ThreatDetectionService` builds its collaborators with `new`, and most caches are `static` (`flushCaches()` exists for that reason). Inspectors and stores cannot be swapped, and Octane needs care. The registered `ActorSignalRecorder` singleton is never injected: the provider passes three arguments and the service creates its own. | `ThreatDetectionService.php:50-68`, `ThreatDetectionServiceProvider.php:214-220` |
| A9 | Medium | **Per-pattern `config()` lookups in the hot loop.** `patternMatches()` reads `pattern_validators` for every pattern evaluation, and `ScanWindows::split()` reads three config keys per segment. The cost is small but runs on every request, and is easy to compile once. | `PatternMatcher.php:458`, `ScanWindows.php:251-253` |
| A10 | Low | **Version targets do not match your brief.** `composer.json` requires `illuminate/* ^12\|^13` and `php ^8.2`. You asked for Laravel 11+ and PHP 8.4+. Laravel 11's security support ended in March 2026, so adding it now means supporting an EOL framework (decision D1). | `composer.json` |

### 2.2 Detection coverage gaps (verified)

Each row is a real HTTP request sent through the shipped middleware in `balanced` mode
with default config. "Logged" lists the rows written to `threat_logs`.

| # | Sev | Payload / vector | Logged | Root cause |
|---|---|---|---|---|
| G1 | Critical | **Cookie** `tracking=1' UNION SELECT password FROM users--` | *nothing* | `cookie` header excluded and cookies never scanned (`PayloadBuilder.php:121`) |
| G2 | High | **Referer** carrying the same UNION | *nothing* | `referer`, `origin`, `host` excluded; only the first 2 values of other headers are read (`PayloadBuilder.php:121-122`) |
| G3 | Critical | **XXE** in `application/xml` body (small) | *nothing* | Bodies that are not form or JSON exist only in the `raw` segment, and `raw` runs **only the evasion patterns** (`PatternMatcher.php:127-147`) |
| G4 | High | SQLi in a `text/plain` body | *nothing* | Same as G3 |
| G5 | Critical | **Upload** named `../../shell.php` containing `<?php system(...)` | *nothing* | File parts removed from the body; filename, extension, MIME and content never inspected (`PayloadBuilder.php:101-105`) |
| G6 | High | `1' /*!50000UNION*/ /*!50000SELECT*/ password FROM users` | *nothing* | Normaliser deletes `/* … */` **including MySQL executable comments**, so the keywords vanish before matching (`Normalizer.php:670`) |
| G7 | High | `' OR '1'='1` and `admin' or true-- -` (classic auth bypass) | *nothing* | No tautology / boolean-context SQLi pattern fires on these forms |
| G8 | High | UNION placed after 70 KB of padding (JSON body or query) | only `Oversized Request Segment` (**low**) | Scan budget is 8 × 8 KB windows (`ScanWindows.php:237-241`); beyond that the payload is unread and the flag is low severity |
| G9 | High | XXE in a 70 KB XML body | *nothing* | Raw body over 64 KB is not read at all, so not even the oversized flag fires (`PayloadBuilder.php:49,175`) |
| G10 | High | `/api/p?u=http://169.254.169.254/...` (SSRF), `/api/p?f=../../../../etc/passwd` | *nothing* | `api_route_filtering` drops **low and medium** on any path containing `/api/`, and SSRF, traversal, LFI and open redirect are all medium (`ThreatDetectionService.php:243-249`, `config:492-495`) |
| G11 | Medium | `$(id)` command substitution; `x%0aid` | nothing / only `LF Injection` | No `$(...)` or newline-command pattern |
| G12 | Medium | SSRF to `http://2852039166/` (decimal form of 169.254.169.254) | *nothing* | Only the decimal form of 127.0.0.1 is covered; IP literals are not parsed and range-checked |
| G13 | Low | SQLi in a parameter **name** | *nothing* | PHP rewrites spaces and dots in names to `_`, which breaks the pattern. The raw query should be scanned with the full rule set, not only evasion rules |
| G14 | Low | Overlong UTF-8 traversal `..%c0%af` | `Double URL Encoding` only | Detected, but mislabelled; no overlong or invalid-UTF-8 decoding |

Detected correctly: plain UNION, stacked `DROP`, `<svg/onload>`, `onerror=alert\`1\``,
`<details ontoggle>`, a tab inside `javascript:`, `${IFS}` commands, 1× and 4× encoded
traversal, `php://filter`, Twig SSTI, an IPv6-mapped metadata address. Benign
`O'Reilly; best books` and `how to select the best laptop` were not flagged.

### 2.3 Security weaknesses in the package itself

| # | Sev | Finding |
|---|---|---|
| S1 | Critical | **Client IP trust behind Cloudflare.** `clientIp()` relies on `$request->ip()`, so it is only as good as `TrustProxies`. Behind Cloudflare and Apache: (a) with no trusted proxies, every request appears to come from a Cloudflare edge IP, and **one auto-ban blocks real users en masse**; (b) with `TrustProxies('*')` and the origin reachable directly, any client can send `X-Forwarded-For: <whitelisted IP>`, and whitelisted IPs **skip detection entirely** (`ThreatDetectionMiddleware.php:60-63`). `doctor` warns about `'*'` but nothing understands `CF-Connecting-IP` or checks that `REMOTE_ADDR` is a Cloudflare range. |
| S2 | High | **Whitelist means "no inspection at all".** An exempt IP skips detection completely. A WAF should only exempt it from *blocking* (and optionally from specific rules), and still log, so a compromised partner IP or a spoofed one stays visible. |
| S3 | High | **Fail-open everywhere, with no explicit policy.** That is right for an IDS. A WAF needs a per-component policy: an inspector error stays fail-open, but a ban-store outage must not unban everyone silently, and a PCRE failure on a high-risk route can be escalated. |
| S4 | Medium | **IPv6 rotation.** Counters and bans key on the full address. A single /64 holds 2⁶⁴ addresses, so per-IP limits are trivially evaded on IPv6 without /64 aggregation. |
| S5 | Medium | **Unprefixed cache keys** (`ddos:{ip}`, `threat_logged:{ip}:{type}`) can collide with the application's keys in a shared cache. |
| S6 | Medium | **An exclusion rule with an empty path disables a label site-wide.** It needs the manage gate, which is good, but it is not audited in the DB, has no expiry, and has no scope finer than a path glob (no route name, no field). |
| S7 | Low | **Oversized requests are just "low".** With enforcement, a body that cannot be fully inspected needs an explicit policy (`allow`, `block` or `inspect-prefix`) per route group, plus a recommended `LimitRequestBody` in Apache. |

### 2.4 Performance

- The scan is fine (sub-millisecond for typical requests).
- The **request-path I/O** is the risk: a synchronous DB insert per detection, a
  synchronous Slack call with a 30 s default timeout, a cache round-trip per request for
  the flood counter, and exclusion-rule cache reads per detected label.
- The WAF needs a strict budget. Target: **p99 added latency under 2 ms on clean
  requests and under 5 ms on blocked ones**, with no network I/O other than one
  hot-store round-trip, and everything else deferred to `terminate()` or the queue.

### 2.5 CSRF (verify, do not reimplement)

- The package's own write endpoints verify CSRF correctly (`AuthorizeThreatDetection`,
  with tests). Nothing checks the **host application's** CSRF posture.
- Recommended: `doctor` and an optional boot-time check that
  - list web routes with state-changing methods that do not pass through Laravel's
    `ValidateCsrfToken`, or are matched by `validateCsrfTokens(except: …)`;
  - flag a wildcard such as `except: ['*']` or broad prefixes;
  - check the session cookie: `secure` in production, `http_only`, and `same_site`
    of `lax` or `strict`;
  - optionally log (not block) `419` responses as a signal, since CSRF failures from
    one IP can indicate a scripted attack.

### 2.6 Strengths to preserve

Redaction before storage. PCRE failure reported as a detection. Windowed scanning.
Repeated decoding. Gates closed by default. CSV, log and LLM-prompt injection safety.
Probe tracking. Actor scoring and correlation. Exports. `doctor`. Fail-safe middleware
(never runs the controller twice). The extensive test suite, including legitimate-traffic
and evasion corpora. **None of this should be rewritten.** The plan wraps it.

---

## 3. Recommended architecture

### 3.1 Layering (defence in depth)

```
┌─────────────── Cloudflare (edge) ──────────────────────────────────────────┐
│ Managed WAF rules (OWASP CRS), DDoS, volumetric rate limits, Bot Fight,    │
│ IP Access Rules / Lists  ◄── optional push of app-level bans (Phase 5)     │
└───────────────────────────────┬────────────────────────────────────────────┘
┌─────────────── Apache ────────┴────────────────────────────────────────────┐
│ mod_remoteip: RemoteIPHeader CF-Connecting-IP + RemoteIPTrustedProxy <CF>  │
│ LimitRequestBody, LimitRequestFields; origin firewall: allow only CF IPs   │
└───────────────────────────────┬────────────────────────────────────────────┘
┌─────────────── Laravel (this package) ─────────────────────────────────────┐
│ Sees what the edge cannot: decoded JSON, the matched route, the signed-in  │
│ user, auth outcomes, app-specific business abuse.                          │
└────────────────────────────────────────────────────────────────────────────┘
```

### 3.2 Request pipeline in the application

```
                              ┌──────────────── hot store (Redis | APCu | DB) ───────────────┐
                              │ bans · rate buckets · strike counters · rule/exclusion snapshot│
                              └───────▲──────────────────────────────▲───────────────────────┘
Phase 0  ClientIdentity               │                              │
         (trusted IP: CF ranges, /64 key, request id)                │
Phase 1  Fast deny ── ban/denylist lookup (O(1)) ─► BLOCK 403        │
Phase 2  Rate limit ── per IP, per /64, per route group ─► 429       │
Phase 3  Inspect ── RequestContext → Inspectors (each returns Findings)
           • ProtocolInspector  (method, content-type allowlist, size, header count, Host)
           • SignatureInspector (existing PatternMatcher behind a Rule engine)
           • UploadInspector    (name, double extension, MIME vs magic bytes, PHP tags)
           • ProbeInspector     (existing ProbeDetectorService)
           • BotInspector       (existing UserAgentClassifier, plus verified-bot allowlist)
Phase 4  DecisionEngine ── anomaly score + policies ─► Decision{allow|log|throttle|block|ban}
           mode: off | monitor (default, today's behaviour) | enforce
           per-rule / per-route overrides; shadow rules never block
Phase 5  Respond ── block view/JSON with request id (no rule details leaked)
         terminate(): log event, counters, strikes, alerts (queued) ──────────┘
                          │
Route-level (after session): firewall.auth
         • Login brute force / credential stuffing (Auth Failed / Lockout events)
         • Per-user limits and user-level bans
         • Enumeration (404 / 403 bursts per actor)
Background (scheduler): ban expiry and escalation · per-minute stats rollup ·
         Cloudflare IP-range refresh · optional threat feeds · optional Cloudflare sync
```

### 3.3 Key components

| Component | Responsibility | Notes |
|---|---|---|
| `ClientIpResolver` | Single source of truth for the client IP | Uses `CF-Connecting-IP` **only** if `REMOTE_ADDR` is in Cloudflare's published ranges (shipped list, refreshed by the scheduler). Otherwise falls back to `$request->ip()`. Produces both `ip` and `actorKey` (IPv4 /32, IPv6 /64). |
| `RequestContext` | Immutable, lazily computed view of the request | Built once: decoded targets (path, query, body, cookies, headers, raw, files), route name, user when known. Replaces ad-hoc `$request->attributes`. |
| `Inspector` interface | `inspect(RequestContext): Finding[]` | Tagged in the container so applications can add their own. |
| `Rule` value object | `id`, `name` (the existing label), `phase`, `targets`, `transforms`, `operator` (regex or phrase), `severity`, `paranoia`, `tags`, `action?` | The existing catalogue migrates into rules **keeping labels as names**, so stored rows, exclusions and dashboards keep working. |
| `DecisionEngine` | Findings → anomaly score → `Decision` | Score uses CRS-style weights (critical 5, error 4, warning 3, notice 2). Default inbound threshold 5 in enforce, so one critical hit blocks and lesser hits must accumulate. Per-route thresholds. |
| `CounterStore` | Atomic increment with TTL, plus get and set | Drivers: **Redis** (preferred), **APCu** (single server, sub-µs, atomic `apcu_inc`), **Database** (fallback, coarse), **Array** (tests). |
| `BanStore` | Durable bans in MySQL, cached hot | `firewall_bans` table (IP/CIDR as `VARBINARY(16)` plus prefix length, reason, rule id, source, hits, `expires_at`). The hot snapshot is refreshed on change and on a short TTL. |
| `Escalator` | Strikes → temporary ban → longer ban | For example 3 blocks in 10 min → 15 min ban, doubling per repeat, capped at 24 h. Policies in config. |
| `EventSink` | Persist and broadcast | Writes after the response (`terminate` / queue). Rolls up per-minute stats. Fires events: `RequestBlocked`, `IpBanned`, `ThreatDetected` (existing). |
| Dashboard | Live view | Poll `?since_id=` every 2-5 s with an ETag (works on plain Apache; no websockets needed). Optional broadcasting via Reverb or Pusher. Ban management, rule hit rates, false-positive workflow. |

### 3.4 State without Redis (your infrastructure)

- **Single Apache server:** use **APCu** for counters and the ban snapshot, with MySQL
  as the durable ban store. APCu is shared across the PHP processes of one host, so the
  per-host scope is acceptable for one box.
- **Several servers, or a need for exact global counts:** Redis is strongly
  recommended. The database driver works but costs a locked write per counted request.
  Keep it as a fallback with coarse windows, and lean on **Cloudflare rate limiting
  rules for volumetric protection**.

### 3.5 False-positive strategy

1. **Ship in monitor mode.** Logs show "would have blocked", so tuning happens before
   any user is affected.
2. **Anomaly threshold plus paranoia levels.** `relaxed`, `balanced` and `strict` map to
   PL1, PL2 and PL3. One weak signal never blocks on its own.
3. **Precise exclusions:** by rule ID, by route name (not only a path glob), by target
   field (existing `safe_fields` and `safe_paths`), with optional expiry and an audit
   row.
4. **Progressive response:** log → throttle → block → temporary ban, never a permanent
   ban without an operator.
5. **Shadow rules:** new or updated rules run in log-only mode for a set period before
   they can block.
6. **Replay:** `firewall:replay` runs stored payloads (redacted) against a candidate rule
   set and reports the decision diff before deploy.
7. **Verified bots:** Googlebot and Bingbot confirmed by reverse-then-forward DNS
   (async, cached), never by user agent alone.
8. **One-click unban and "false positive → exclusion"** from the dashboard. The existing
   flow is extended to rule IDs.

---

## 4. Improvement roadmap

| Phase | Theme | Outcome | Behaviour change for current users |
|---|---|---|---|
| **0** | Foundations and safety | Trusted IP, async I/O, indexes, counter store, version baseline, CSRF/proxy doctor checks | None, apart from faster responses and a new migration |
| **1** | Coverage | G1-G14 closed, each with a regression test | More detections (logged only) |
| **2** | Rule engine and scoring | Rule IDs, targets, paranoia, anomaly scoring, label compatibility | None (scores are shown alongside the old confidence) |
| **3** | Enforcement | Monitor/enforce mode, decision engine, block responses, bans, escalation, kill switch | **Opt-in only** (`FIREWALL_MODE=enforce`) |
| **4** | Rate limiting and abuse | Per-IP, /64, route and user limits; login brute-force and stuffing defence; scanner bans; verified bots | Opt-in |
| **5** | Live monitoring | Live dashboard, ban management, rule stats, queued alerts with throttling and digests, optional Cloudflare sync | Additive |
| **6** | Hardening and release | Load tests, false-positive corpus, attack regression corpus, docs, 2.0 release | Major version |

---

## 5. Step-by-step implementation plan

Each step is a small, reviewable PR with its own tests, and `composer check` stays green.
File names are proposals.

### Phase 0: Foundations (no detection or blocking change)

0.1 **Version baseline (decision D1).** Set `php: ^8.4`. Choose `illuminate/*` `^12|^13`
(recommended) or add `^11`, which also needs testbench `^9` and a CI matrix entry.
Update the README badges and the support matrix test.

0.2 **`ClientIpResolver`** (`src/Support/ClientIpResolver.php`).
- Ship Cloudflare's IPv4 and IPv6 ranges as data, with config `firewall.proxy.cloudflare`
  set to `auto`, `on` or `off`.
- Trust `CF-Connecting-IP` only when `REMOTE_ADDR` is in those ranges.
- Expose `actorKey()` (/64 for IPv6).
- Replace the two `clientIp()` call sites.
- Tests: a spoofed header from a non-Cloudflare address is ignored; Cloudflare plus the
  header is honoured; `ConflictingHeaders` still handled.

0.3 **Doctor checks.**
- Origin reachable without Cloudflare (`TrustProxies('*')` while Cloudflare mode is on).
- `mod_remoteip` advice.
- CSRF coverage of state-changing web routes and the `except` list.
- Session cookie flags.
- Cache store suitable for counters (fixes the driver-vs-store-name bug in
  `DdosMonitor.php:136`).

0.4 **Async side effects.**
- Move inserts, Slack and events to `terminate()` (deferred after the response is sent)
  when the queue is off. Keep the queue option.
- Add `timeout(3)` and `connectTimeout(2)` to the Slack call, and throttle alerts
  globally (N per minute, then a digest).

0.5 **Migration: indexes.** Add an additive, publishable migration with
`index(created_at)`, `index(ip_address, created_at)` and
`index(threat_level, created_at)`. `doctor` reports when it is missing.

0.6 **`CounterStore` contract** with Redis, APCu, Database and Array drivers.
`DdosMonitor` moves onto it (behaviour otherwise unchanged). Prefix every key with
`firewall:`.

0.7 **Hot-path config compile.** Build one immutable settings object per process
(Octane-safe flush), used by `PatternMatcher` and `ScanWindows`.

0.8 **Benchmark harness** (`tests/Benchmark`, excluded from the default suite) that
records the scan time and the full middleware overhead, so later phases can be checked
against the latency budget.

### Phase 1: Coverage (still log-only)

1.1 **Cookies segment.** Scan cookie values. Laravel's encrypted cookies are skipped by
name, using `EncryptCookies::$except` inverted, plus a `firewall.cookies.skip` list. The
session and XSRF cookies are never stored. Tests for G1.

1.2 **Headers.** Add `referer` and `origin` to the scan as their own targets with lower
weight. Read every value, not only the first two. Validate `Host` against
`app.url` and trusted hosts (finding only). Test G2.

1.3 **Raw body through the full rule set.** For content types other than form and JSON
(XML, text, GraphQL, anything unknown), run the full rule set on the decoded raw body,
not only the evasion rules. Add an XML-specific inspector: `<!DOCTYPE` with
`<!ENTITY … SYSTEM|PUBLIC>`, parameter entities, and XInclude. Tests G3 and G4.

1.4 **Oversize policy.**
- Raw bodies over 64 KB are read as a bounded prefix plus suffix instead of being
  skipped.
- `scan.oversized_level` defaults to `medium`.
- Add a new `firewall.body.max_inspect_bytes` and `firewall.body.oversize_action`
  (`log`, `block`) for Phase 3.
- Tests G8 and G9.

1.5 **`UploadInspector`.**
- Filename: traversal, NUL bytes, double extensions (`.php.jpg`), executable extensions
  (`php`, `phtml`, `phar`, `pht`, `php5`, `shtml`, `htaccess`).
- Declared MIME compared with the magic bytes found by `finfo`.
- PHP open tags and polyglot markers in the first 64 KB of each file.
- SVG with `<script>` or `on*=` handlers.
- Test G5.

1.6 **Normaliser fixes.**
- Unwrap MySQL executable comments (`/*!NNNNN x */` becomes ` x `) instead of deleting
  them.
- Handle `#` and `-- ` line comments.
- Overlong and invalid UTF-8 sequences become a finding, then are decoded.
- Optional NFKC for fullwidth forms.
- Tests G6 and G14.

1.7 **New signatures.**
- Boolean and tautology SQLi in a quote context (`'\s*(or|and)\s*('?\w+'?\s*[=<>]|true|false)`
  with a comment terminator).
- `$(…)` and newline-separated commands.
- Error-based functions (`extractvalue`, `updatexml`).
- Each one is tested against the existing legitimate-traffic corpus first. Tests G7 and
  G11.

1.8 **SSRF by parsing, not regex.** Extract URL-looking values, parse the host, convert
decimal, octal, hex and IPv6-mapped forms to an IP, and check private, link-local and
metadata ranges with `IpUtils`. Test G12.

1.9 **Raw query through the rule set** so that parameter names are scanned before PHP
mangles them. Test G13.

1.10 **`api_route_filtering` default.** Stop suppressing medium on `/api/*`. Instead,
suppress only the `low` and bot-UA classes, and list SSRF, traversal and LFI as never
suppressible. This is a behaviour change (more rows), so it is noted in UPGRADING.
Test G10.

### Phase 2: Rule engine and scoring

2.1 Add the `Rule` value object and a `RuleSet` compiled once per process and cached in
`bootstrap/cache` via `firewall:cache`, like `config:cache`.

2.2 Migrate the built-in catalogue into rule definitions (PHP arrays under
`resources/rules/*.php`).
- IDs in reserved ranges: 100xxx SQLi, 200xxx XSS, and so on.
- The existing labels become `name`.
- `threat_levels` substring mapping becomes an explicit severity per rule. The old map
  is still honoured for custom patterns.

2.3 Custom patterns: accept the existing string and array forms (backwards compatible)
and the new full rule form.

2.4 `DecisionEngine` scoring with severity weights and paranoia levels. Store
`rule_ids`, `anomaly_score`, `action` and `request_id` on `threat_logs` (additive
migration). Keep `confidence_score` populated for existing dashboards.

2.5 Exclusions: add `rule_id`, `route_name`, `target`, `expires_at` and
`created_by_user_id`, with an audit table. Keep label-based rules working.

### Phase 3: Enforcement (opt-in)

3.1 `firewall.mode` set to `off`, `monitor` (default) or `enforce`, plus per-route
overrides (`firewall:enforce` and `firewall:monitor` middleware aliases).

3.2 New `FirewallMiddleware`, to be **prepended** after `TrustProxies`. It wraps phases
0-5. `ThreatDetectionMiddleware` stays as an alias that runs it in monitor mode, so
existing installs are unchanged.

3.3 Block responses.
- Configurable view or JSON (`403`; `429` with `Retry-After`).
- Shows only a request ID, never the rule or the payload.
- `X-Firewall-Request-Id` header for support lookups.

3.4 `firewall_bans` table and `BanStore`; `Escalator` policies; commands
`firewall:ban`, `firewall:unban`, `firewall:bans` and `firewall:allow`.

3.5 Whitelist semantics. `whitelisted_ips` becomes "never block, still inspect and
log". Add `firewall.bypass_ips` for true bypass (documented as dangerous).

3.6 Failure policy per component.
- Inspector exception: log and allow.
- Ban store unreachable: use the last good snapshot.
- PCRE failure: a finding with configurable severity.
- Global kill switch: `FIREWALL_MODE=off`, plus an emergency `firewall:disable` that
  writes a cache flag.

3.7 Events `RequestBlocked` and `IpBanned` (isolated from listener errors, as today).

### Phase 4: Rate limiting and automated abuse

4.1 Rate-limit policies built on the `CounterStore`: sliding-window or token-bucket
limits keyed per IP, per /64, per route group and per user (in the route-level
middleware). Config examples: `login: 5/min per ip+username`, `api: 120/min per user`.

4.2 Brute force and credential stuffing. Listen to `Illuminate\Auth\Events\Failed`,
`Lockout` and `Login`, and track three signals:
- failures per (IP, username);
- distinct usernames per IP, which indicates stuffing;
- distinct IPs per username, which indicates a distributed attack.
The response escalates: throttle, then block, then ban, with a notification.

4.3 Scanner behaviour: a burst of 404s or probes per actor in a window leads to a
temporary ban (uses the existing probe tracking).

4.4 Bots: verified-bot allowlist via async reverse-then-forward DNS, cached for 24 h.
Headless signatures feed the score but never block on their own. Optional Cloudflare
Turnstile challenge as an action for HTML routes.

### Phase 5: Live monitoring and alerting

5.1 A `firewall_stats_minute` rollup table (counts by action, rule, IP and route),
written in `terminate()` with batched upserts.

5.2 Dashboard live mode: poll `/api/events?since_id=` every 3 s with an ETag, pause when
the tab is hidden. Panels for blocked and allowed counts, top rules, top actors, active
bans (with unban), mode banner (monitor or enforce), and "would have blocked" in monitor
mode.

5.3 Alerts: queued notifications (Slack, mail, generic webhook) with severity
thresholds, per-type throttling and an hourly digest. Webhook payloads are signed with
HMAC.

5.4 Optional Cloudflare sync: push bans longer than X minutes to a Cloudflare IP List
through the API, so repeat offenders are stopped at the edge. Needs an API token with
lists scope (decision D4).

5.5 Optional `/metrics` endpoint in Prometheus text format, gated.

### Phase 6: Hardening and release

6.1 Attack regression corpus (YAML cases in the style of go-ftw, covering each rule ID
and the G1-G14 cases), plus an expanded legitimate-traffic corpus. CI fails if a rule
starts matching the legitimate corpus.

6.2 Load test (k6 or ab) against a sample app on Apache: compare p50 and p99 with the
package off, in monitor mode and in enforce mode. The budget from §2.4 is the release
gate.

6.3 Documentation:
- New `docs/enforcement.md`, `docs/rules.md`, `docs/rate-limiting.md` and
  `docs/cloudflare-apache.md` (mod_remoteip, origin lock-down, recommended Cloudflare
  rules).
- Update `docs/configuration.md`, which `DocumentationTest` enforces.
- UPGRADING to 2.0.

6.4 Package description and README: "IDS by default, WAF when enabled".

---

## 6. Decisions needed before implementation

| # | Decision | Recommendation |
|---|---|---|
| D1 | Laravel 11 support? (EOL for security since March 2026; the package is currently 12 and 13 only) | **Laravel 12+ only**, PHP ^8.4 |
| D2 | Hot state backend: is Redis available, or only APCu and MySQL? | Redis if you can, otherwise **APCu + MySQL** on a single server |
| D3 | Default mode after upgrade | **`monitor`** (no surprise blocking) |
| D4 | Push bans to Cloudflare via API? | Yes, as an optional Phase 5 feature |
| D5 | Keep the package name and namespace, or rebrand to a firewall name? | Keep, ship as **2.0** |

---

## Appendix A: verification method

The coverage findings come from a PHPUnit harness that extends the package's own
`TestCase`. It sends real HTTP requests through the `threat-detect` middleware (SQLite
in memory, `balanced` mode, default config, array cache) and reads back `threat_logs`.
The timings come from calling `detectThreatPatternsWithContext()` 300 times per case on
PHP 8.4.27 with PCRE JIT. Both harnesses are in the session scratchpad, not in the
repository. They become the seed of the Phase 1 regression tests.
