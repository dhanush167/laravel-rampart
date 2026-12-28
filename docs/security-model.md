# Security model

What the package is, what it is not, and the limits you should plan around.

## What it is

A **passive, application-level intrusion detection system**. It watches HTTP
requests as your application receives them, scores what looks hostile, and
records it with the context only the application has: the exact route, the
decoded payload, the signed-in user. By default it never blocks, filters or
modifies a request; [enforcement](enforcement.md) is an opt-in layer on top.

It sits *alongside* a WAF or edge service, not instead of one:

| | **This package** | **WAF** (ModSecurity + CRS, Cloudflare) | **Edge / CDN** |
|---|:---:|:---:|:---:|
| Blocks malicious requests | only with [enforcement](enforcement.md) on; logs only by default | yes | yes |
| Full application context (route, decoded payload, user) | yes | partial | no |
| Threat log in your own database, with a dashboard | yes | varies | edge only |
| Works with no external service | yes | depends | no |
| Stops traffic before it reaches your server | no (it can [hand long bans to Cloudflare](monitoring.md#cloudflare)) | cloud WAF only | yes |

An edge or WAF is the lock on the door; this is the camera inside, with enough
context to tell you what is being tried on which route, by whom and how often.
Use it to feed real decisions (fail2ban bans, rate limits, geo-blocking) with
data your edge layer never sees.

## What it is not

- **Not a replacement for a WAF.** By default it stops nothing. With
  [enforcement](enforcement.md) switched on it refuses requests that score as
  attacks, but it only sees what reaches PHP: volumetric floods, TLS-level abuse and
  anything Apache or Cloudflare answers on its own never arrive. Use it behind an
  edge service, not instead of one.
- **Not a substitute for secure code.** Parameterised queries, input validation
  and output escaping are your defences. This package assumes your code is
  already secure and gives you visibility.
- **Not complete, and it cannot be.** Pattern matching catches attacks that
  *look like* known attacks. A novel technique, or a familiar one rewritten
  enough, passes unlogged, and you are not told that it did. Silence means
  "nothing matched", never "nothing happened". Where it earns its place is the
  high-volume, low-effort traffic that makes up most of what hits a public
  Laravel application: scanners, recon probes, off-the-shelf injection strings,
  credential sprays.
- **Not a tamper-proof audit log.** It lives in your database. An attacker who
  gets database access can edit it.

## How much of a request is read

Query, body and header data are scanned in overlapping windows (8,000 bytes
each, 512 bytes of overlap, at most 8 windows), which covers about 60 KB of a
segment. Each regex still never sees more than one window, so the cost of
scanning is bounded, and a payload that straddles a boundary is still whole in
one of them.

A form or JSON segment that is larger than that is **reduced before it is
scanned**: the fields that pass the cheap attack pre-screen are kept, and the
rest (the filler) are dropped. Padding in one field therefore cannot push a
payload in another out of view, however many fields there are. The request is
reported as `Oversized Request Segment` (medium severity by default), because
that much data in one request is a signal whether or not anything matched.

What is still unread:

- a **single field** larger than the budget: only its first 60 KB is scanned;
- a body that is not a form or JSON (XML, text) larger than 64 KB: only its
  first and last 29 KB are read, because the middle was never buffered. An XXE
  declaration sits in the first bytes, so it is still seen;
- an attacker who fills the segment with fields that all look suspicious: they
  stay in the reduced segment and can push each other out of the budget.

So:

- set a **request-size limit at your web server** (`client_max_body_size` in
  nginx, `LimitRequestBody` in Apache): it is the only thing that bounds what
  is read at all;
- raise `scan.max_windows` if you accept large bodies and can spend the CPU, or
  lower it if you cannot, accepting the gap.

The cost of an oversized body is a loud, deduplicated `Oversized Request
Segment` row, not silence.

## The package must not make things worse

These invariants are tested, and a change that breaks one is a bug:

- **Passive by default.** `ThreatDetectionMiddleware` has no code path that aborts,
  redirects or rewrites a request or response, and calls `$next` exactly once,
  outside its `try`. Only `FirewallMiddleware`, registered by choice and set to
  `enforce`, ever refuses a request, and in `monitor` mode it is as passive as the
  other.
- **Fail-open.** Anything inside detection that throws (a bad regex, an
  unreachable cache, a full disk, a failing listener or guard) is caught and
  logged quietly, and the request proceeds.
- **Bounded.** A regex that cannot complete is reported as `Pattern Evaluation
  Failure` instead of being read as clean; stored fields are length-capped; the
  flood and signal counters have ceilings, so an attacker cannot turn the log
  into a write amplifier.
- **Secure by default.** The dashboard and API are off, and when on are closed
  to everyone but `local` until you define the gates. Writes need a second,
  separate ability and a CSRF token on session requests.
- **Detecting is not storing.** Credentials are masked before storage; see
  [Privacy](privacy-and-redaction.md).
- **No network you did not choose.** The passive middleware makes no network
  call. Everything that does is listed, with what it sends, in
  [What leaves your server](privacy-and-redaction.md#what-leaves-your-server):
  geo-enrichment and the alert channels when you configure them, the Cloudflare
  sync when you switch it on, and, once you register `FirewallMiddleware`, DNS
  lookups for clients that claim to be a search-engine crawler.

## Where the package itself can be attacked

| Surface | Defence |
|---|---|
| Log poisoning, so a payload reaches the dashboard | Everything is escaped on output, and a Content-Security-Policy with no external host limits what a missed case could do. |
| CSV export opened in a spreadsheet | Formula-leading cells are prefixed (`=`, `+`, `-`, `@`, control characters, after leading whitespace). |
| Slack message markup injection | Request-controlled text is escaped before it is sent. |
| fail2ban and blocklist exports run as root | The jail name is validated, and every address is validated before it is written to a command line. |
| Catastrophic regex backtracking (ReDoS)[^redos] | Each regex sees at most one window; the shipped patterns are timing-tested; a failing pattern is reported, not skipped. |
| Marking a false positive to blind the detector | Needs `manageThreatDetection`, a CSRF token on session requests, and creates a rule scoped to one label on one exact path, never wider. A row whose path cannot be stored exactly creates no rule. |
| Spoofing the client address | See [TrustProxies](operations.md#before-you-enforce-on-an-ip-address). |
| A forged `X-Forwarded-For` hiding an attacker behind a whitelisted address | Same; `doctor` warns when a whitelist sits behind wildcard proxy trust. |

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md). Anything that stops an attack being
*recorded* (a request that makes the write fail, an input that switches
detection off, a way to silence detections for other requests) is a
vulnerability in the package, not a missed pattern, and should be reported
privately.

[^redos]: Bhuiyan et al., *SoK: A Literature and Engineering Review of Regular
Expression Denial of Service (ReDoS)*, 2024.
[arXiv:2406.11618](https://arxiv.org/abs/2406.11618)
