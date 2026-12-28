# How detection works

## The pipeline

For each request the middleware, in order:

1. **Decides whether to look.** Detection must be enabled for the current
   environment, the client address must not be whitelisted, and the path must
   pass `only_paths` and `skip_paths`.
2. **Checks the path against the probe list.** A request for `/.env` or
   `/wp-login.php` is a detection on its own, with no payload needed. Details
   in [Probes](#probes).
3. **Builds the segments to scan** (see [What is scanned](#what-is-scanned)).
   Each is cut into overlapping windows; see
   [Security model](security-model.md#how-much-of-a-request-is-read).
4. **Normalises each segment** until it stops changing: HTML entities, `\x` and
   `\u` escapes (fullwidth forms such as `＜script＞` become ASCII), IIS
   `%uXXXX`, percent-encoding (repeatedly, including overlong UTF-8 such as
   `%c0%af`), SQL comments (MySQL's `/*!50000UNION*/` is unwrapped, not
   deleted), and whitespace. A payload with `#` or `--` line comments is also
   matched with them removed, as an extra view, never in place of the original.
   Stacking two evasions does not get past it.
5. **Matches rules.** Every pattern is a [rule](rules.md) with an id. A cheap
   pre-screen picks which categories of rule could apply to a segment, so clean
   traffic skips most regexes.
6. **Applies validators.** A pattern can require that its match also passes a
   checksum (Luhn, Verhoeff), which removes most false positives for numbers.
7. **Scores confidence** and compares it with the floor for the current mode.
   Separately, it adds up the findings into an [anomaly score](rules.md#scoring)
   for the request.
8. **Drops what you told it to ignore:** exclusion rules, `content_paths`,
   `api_route_filtering`.
9. **Deduplicates.** The same address and the same type is written once per
   five minutes, so a flood does not become one row per request. An IPv6
   address counts as its /64, so a client cannot dodge this by changing address
   on every request; the row keeps the address that was seen first.
10. **Stores the row** (credentials masked first), dispatches the
    `ThreatDetected` event, and sends the Slack alert if configured.

Then the request carries on. The middleware catches its own exceptions, calls
`$next` exactly once, and never changes the response.

A stored type reads `[source] Label`, for example `[probe] Environment File`.

## What is scanned

| Segment | What goes in it | Notes |
|---|---|---|
| `path` | The URL path | Skipped when a probe already matched it. |
| `query` | Query parameters | |
| `params` | Parameter *names*, as the client sent them | Only names PHP rewrites (spaces and dots become `_`), so an injection in a name still matches. A label already found in `query` is not counted twice. |
| `body` | Form fields and JSON | **Also** XML, plain text, GraphQL and JSON that does not parse, read as text. |
| `headers` | Every header value (up to 10 each) | Not `Cookie`, `Authorization`, `Referer`, `Origin`, `Host`. |
| `cookies` | Cookie values | Not the session, the XSRF token, remember-me, or anything that is a Laravel encrypted value (`scan.cookies.skip` adds more). |
| `referer` | `Referer` and `Origin` | |
| uploads | Each file's extension and first 64 KB | See below. |
| `raw` | The still-encoded query and body | Evasion patterns only. |

**Cookies and the Referer are held to a higher standard.** They carry values
nobody typed, so only attack patterns of **medium or high** severity run there:
no credential or personal-data detectors (every session cookie would trip them),
no encoding-evasion patterns (every percent-encoded search URL in a Referer
would), and none of the low-severity SQL patterns that match ordinary English.
They are stored with a detection only when something matched in them.

**Uploads** are checked for an executable extension (`.php`, `.phtml`, `.phar`,
`.asp`, `.jsp`, `.cgi`, `.htaccess` and others), an executable word *inside* the
name (`shell.php.jpg`), PHP code in the first bytes of any file, and a script
inside an SVG. The file is never stored, moved or changed. Turn it off with
`THREAT_DETECTION_UPLOADS=false`.

**SSRF is parsed as well as matched.** The patterns know `127.0.0.1` and
`169.254.169.254`. A URL whose host is `2852039166`, `0x7f000001`, `0177.0.0.1`,
`127.1` or `[::ffff:7f00:1]` is read the way an HTTP client would read it and
reported as `SSRF Obfuscated Address` when the address is internal.

**Large requests.** A form or JSON segment over the scan budget is first reduced
to the fields the cheap pre-screen cannot clear, so padding in one field cannot
hide an attack in another, and is reported as `Oversized Request Segment`. A body
that is not a form or JSON is read in full up to 64 KB; beyond that only its
first and last bytes are read, from the stream.

## What is detected

| Category | Examples |
|---|---|
| **SQL injection** | `UNION SELECT`, tautologies (`' OR '1'='1`), a closed quote followed by a comment (`admin'--`), error-based functions (`extractvalue`, `updatexml`), boolean and time-based blind, `CHAR()` encoding, DDL and DML statements, file functions (`INTO OUTFILE`, `LOAD_FILE`), metadata probes (`information_schema`), `ORDER BY` enumeration, hex strings |
| **NoSQL injection** | MongoDB `$ne`, `$gt`, `$regex`, `$where` |
| **Cross-site scripting** | Script tags, event handlers, SVG payloads, `javascript:` URIs, DOM access, CSS expressions, iframes and embeds |
| **Code execution** | Shell functions, `eval`, base64 decode-and-run, PHP and Java deserialization, `assert`, `create_function`, `preg_replace /e` |
| **Template injection** | Blade, Jinja2, Velocity, JSP and ASP, expression-language `${…}`, arithmetic probes such as `{{7*7}}` |
| **Command injection** | Linux (chains, `$(id)`, `curl`, `wget`, `nc`, reverse shells) and Windows (`cmd.exe`, PowerShell, `net user`) |
| **File access** | Directory traversal, LFI/RFI protocols, sensitive files (`.env`, `.git`, `composer.json`, `.ssh`, `.aws`) |
| **SSRF** | Loopback and private ranges, hex, decimal, octal and short-form addresses, IPv6-mapped IPv4, cloud metadata endpoints, DNS-rebinding services |
| **Other injection** | LDAP, XPath, CRLF and header injection, null bytes, SSI, XXE, prototype pollution, open redirect, GraphQL introspection |
| **Protocol abuse** | HTTP request smuggling (`CL`/`TE`) |
| **Known exploits** | Shellshock, Spring4Shell, Log4Shell, PHPUnit `eval-stdin`, Drupalgeddon, web shell signatures |
| **Scanners and bots** | sqlmap, Nikto, Nmap, Burp, Nuclei, ffuf, feroxbuster and dozens more; headless browsers; AI-training crawlers; empty and scripted user agents |
| **Credentials and tokens in transit** | Passwords, API keys, bearer tokens, JWTs and session IDs sent where they should not be |
| **Personal data** | Opt-in [regional packs](#regional-pii-packs) |
| **Floods** | Request counts over a threshold in a window |
| **Uploads** | Executable extensions, double extensions, PHP code in a file, scripted SVG |
| **Evasion** | The encodings above (including overlong UTF-8), reported on their own when they decode into something hostile |

The patterns live in `src/Detection/PatternCatalogue.php` (built in) and in the
`custom_patterns` block of the config (shipped extras). Run
`threat-detection:doctor` to see whether any of your own patterns shadow a
built-in one.

## Confidence and severity

**Severity** (`high`, `medium`, `low`) belongs to the pattern. It is decided by
keywords in the pattern's label, matched against `threat_levels`, or set
directly with `'level'` on a custom pattern. A label that matches nothing is
`low`.

**Confidence** (0–100) belongs to the request:

| Contribution | Points |
|---|---|
| Any match | 20 |
| Each further match in the same request (at most three) | +15 |
| At least one high-severity match | +15 |
| At least one match in the path, query or headers (weight above 1) | +10 |
| An attack-tool user agent (sqlmap and the like) | +25 |
| Mode `strict` / `relaxed` | +10 / −10 |

The score is clamped to 0–100 and labelled `low` (below 26), `medium` (26–50),
`high` (51–75) or `very_high` (76 and up).

## Detection modes

| Mode | Patterns that run | Confidence floor | Use it when |
|---|---|---|---|
| `strict` | All | 0 | You would rather see everything and triage. |
| `balanced` *(default)* | All | 10 | Most applications. |
| `relaxed` | High severity only | 25 | A content-heavy site where lower severities are mostly noise. |

`min_confidence` raises the floor further. The higher of the mode's floor and
`min_confidence` applies. A request that the [firewall](enforcement.md) refuses, or in
`monitor` mode would have refused, is recorded whatever its confidence.

## Probes

Probe tracking logs a request for a path that has no business existing on your
application: `/wp-admin` on a site that is not WordPress, `/.env`,
`/phpmyadmin`, `/actuator`, `/vendor/phpunit/…`, and about fifty more. The path
itself is the evidence, so no payload is required. A probe that also carries an
injection produces both rows.

```php
'probe_tracking' => [
    'enabled' => true,
    'default_level' => 'medium',
    'paths' => [
        '/wp-admin/*' => 'WordPress Admin',
        '/internal-tool' => ['label' => 'Internal Tool', 'level' => 'high'],
    ],
],
```

Paths accept `*` wildcards. A path's value is a label, or an array with a
`label` and its own `level` (`high`, `medium` or `low`; anything else falls
back to `default_level` with a logged warning).

**Register the middleware globally to see probes.** Group and route middleware
only runs once the router has matched a route, and a probe is a request for a
route that does not exist. See [installation](../README.md#installation);
`threat-detection:doctor` warns when this is the case.

The [AI-infrastructure pack](ai-threats.md#ai-infrastructure-probes) is an
opt-in extension of the same mechanism.

## Custom patterns

Add your own to `custom_patterns`:

```php
'custom_patterns' => [
    '/\/my-admin-panel/i' => 'Custom Admin Panel Probe',

    '/\b(?:\d[ -]?){13,19}\b/' => [
        'label'     => 'Card Number Detected',   // required
        'level'     => 'high',                   // low | medium | high
        'contexts'  => ['query', 'body'],        // query | body | headers; default all
        'validator' => 'luhn',                   // post-match checksum
    ],
],
```

- `level` sets severity directly instead of deriving it from the label.
- `contexts` limits where the pattern runs. A card pattern that only makes
  sense in a body stops matching digit runs in headers.
- `validator` names a checksum the match must also pass (`luhn`, `verhoeff`).
  The same can be set from outside with `pattern_validators`, which maps a
  label to a validator. The inline form wins.

A regex that does not compile is skipped and logged once. A malformed option
fails open: the pattern still runs, unrestricted, and a warning is logged, so a
config mistake never silently disables a detection. An unknown validator name
does the same.

Patterns are matched against *normalised* text, not the bytes as sent, so write
them for the decoded form. Avoid nested quantifiers and overlapping
alternations: a pattern that can backtrack catastrophically is a
denial-of-service risk to your own application. The test suite includes a
timing guard for the shipped patterns
(`tests/Feature/RegexSafetyTest.php`); run it against yours.

An entry of yours for the same regex replaces the built-in or pack one;
`threat-detection:doctor` reports when that happens, because later fixes to the
maintained pattern then never reach you.

## Regional PII packs

An identifier is only meaningful where it is issued: a ten-digit run is a
mobile number in one country and an order id in another. So personal-data
patterns come as packs, off until you turn them on.

```env
THREAT_DETECTION_PII_INDIA=true
```

| Pack | Patterns | Notes |
|---|---|---|
| `india` | Aadhaar (Verhoeff-checked), PAN, mobile number, bank account number, IFSC code | While the pack is on, its labels are masked in stored payloads. The bank-account and mobile patterns are deliberately broad, so expect to tune them (see [Tuning](tuning.md)). |

To add another country, use `custom_patterns` with a `validator`, and add the
label to `redact.labels` so the value is not stored.

## Operator helpers

The package decides; you enforce. These are available from the facade:

| Call | Returns |
|---|---|
| `ThreatDetection::isWhitelisted($ip)` | Whether the address is on `whitelisted_ips`. |
| `ThreatDetection::isBlocklisted($ip)` | Whether it is on `blocklisted_ips` (CIDR supported; the whitelist wins). |
| `ThreatDetection::ddosRequestCount($ip)` | Requests counted in the current window. |
| `ThreatDetection::isDdosThresholdExceeded($ip)` | Whether that count is over `ddos.threshold`. |
| `ThreatDetection::getIpStatistics($ip)` | Totals for one address. |
| `ThreatDetection::detectCoordinatedAttacks($minutes, $minIps)` | Several addresses hitting the same URL. |
| `ThreatDetection::detectAttackCampaigns($hours)` | One attack type from many addresses. |
| `ThreatDetection::detectRapidAttacks($minutes, $min)` | One address, many detections, quickly. |
| `ThreatDetection::getCorrelationSummary()` | All of the above in one array. |

Enforcing on them is covered in
[Operations](operations.md#acting-on-the-data).
