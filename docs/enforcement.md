# Enforcement

Until now the package only recorded. This page is about the part that refuses
requests, which is **off until you turn it on**.

## The three modes

`THREAT_DETECTION_FIREWALL`:

| Mode | What happens |
|---|---|
| `monitor` (default) | Requests are detected, scored and recorded. **Nothing is ever refused.** A row that would have been blocked says so: `action_taken` is `would_block`. |
| `enforce` | A request is refused when it reaches the threshold, and an address that keeps being refused is banned. |
| `off` | Nothing runs. |

Run `monitor` first, for as long as it takes to trust it. The dashboard and the
`threat_logs.action_taken` column then show exactly what enforcement would have
done to your real traffic, before it does it to anyone, and
[`threat-detection:ready`](#is-it-safe-to-turn-on) says whether that is safe.

## Turning it on

**1. Register `FirewallMiddleware` instead of `ThreatDetectionMiddleware`**, with
`append`, so that `TrustProxies` has already run and the client's address can be
trusted:

```php
// bootstrap/app.php
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;

->withMiddleware(function (Middleware $middleware) {
    $middleware->append(FirewallMiddleware::class);
})
```

It does everything the old middleware did, in the same order, so replacing one
with the other changes nothing while the mode is `monitor`. With the old
middleware still registered, `enforce` refuses nothing, and
`threat-detection:doctor` says so.

**2. Migrate** (`vendor:publish --tag=threat-detection-migrations` then `migrate`)
so bans can be remembered. Without the `threat_bans` table requests are still
refused by score; addresses just cannot be banned.

**3. Check it:** `php artisan threat-detection:doctor`.

**4. Let it watch for a week, then ask it:** `php artisan threat-detection:ready`
([below](#is-it-safe-to-turn-on)).

**5. Set `THREAT_DETECTION_FIREWALL=enforce`.** To roll out one area at a time, stay
in `monitor` and list the paths to enforce:

```php
'firewall' => ['mode' => 'monitor', 'enforce_paths' => ['login', 'admin/*', 'api/*']],
```

Or enforce everywhere except what you name: `'monitor_paths' => ['webhooks/*']`.
The firewall runs before the router has picked a route, so these are paths, not
route names.

## Is it safe to turn on?

```bash
php artisan threat-detection:ready
```

This goes through the requests that enforcement would have refused in the last 7 days,
judges each of them again by the settings you have now, and answers **yes**, or **not yet**
with what to look at and what to do about it:

```
  Blocking would have refused 218 requests from 183 addresses.
  ...
  This may be a real visitor:

  1. XSS Script Tag on /admin/posts/{post} (last: /admin/posts/48)
     3 requests by 1 signed-in user (id 3)
     Last: 2026-12-22 11:05 from 203.0.113.9
     If that is normal use, let it through on that page:
       php artisan threat-detection:exclude --rule=120001 --path='admin/posts/*'

  NOT YET. Look at the one above first.
```

Most of a log is scripts asking for pages you do not have. Those are counted and left at
that. What it points out is:

| Sign | Why it may be a real visitor |
|---|---|
| Somebody was signed in | The clearest sign there is, though an attacker can have an account too |
| An ordinary browser, on a page that exists | Browsers mark what they send (`Sec-Fetch-Site`), and scripts that call themselves one seldom do |
| An address that sends data to the same page on different days | So does an app, a partner or a payment service |
| A row you marked as a false positive | It would still be refused: its exclusion is gone, or does not cover that page |
| A private, reserved or Cloudflare address | It is not the visitor's own. Behind a proxy that is not trusted, everybody looks like it |

None of these proves anything. What a customer pastes into a form can be an attack letter for
letter, so look at what was sent before you let it through.

It says **yes** when the firewall was recording for the whole period and none of these is
left. That is as much as a log can tell, so know [the emergency stop](#the-emergency-stop)
all the same.

- **The week starts when you install or update to a version with this command.** Before that,
  rows from the global firewall do not say who was signed in. `--days` takes another number.
- **When nothing has been recorded yet**, it asks you to open your site with a test address
  (`/?q=<script>alert(1)</script>`). That visit is counted, and never taken for a visitor.
- **It changes nothing**, and exits 0 only when there is nothing to look at, so a script can ask it.
- **A field you exempt afterwards** (`safe_fields`, `safe_paths`) does not change the rows that
  are there. Wait a day, and look at that day: `--days=1`.
- **A login lock** after too many wrong passwords is counted, and is no reason for a "not yet"
  unless the person did get in after all.
- **Once you enforce, run it now and then.** It then looks at who was refused. Those requests
  never got as far as your login, so it cannot say who was signed in, and points at the pages
  behind a login (the `auth` middleware) instead.

## What counts as an attack

Every finding in a request adds a weight to its [anomaly score](rules.md#scoring)
(high 5, medium 3, low 2). A request is refused when the score reaches the
threshold (5): one high finding, or two medium ones.

**Only precise rules count towards a block.** Recording uses every rule, including
the noisy ones, so you see everything. But `THREAT_DETECTION_ENFORCE_PARANOIA`
(default `2`) keeps rules graded noisier than that from ever *refusing* anyone. The
low-severity SQL rule that matches "please select the best option from the list"
is one: it is recorded, and cannot block. Raise the level to act on more, lower it
to act on less.

Exclusions and `api_route_filtering` apply: a finding you have told the package to
ignore does not count against the request, so **marking a block as a false positive
works** as the way out. (Not for a rate limit or a login lock: there, [change the
number](rate-limiting.md#what-it-records).)

## What it will do to your real users on day one

Read this before setting `enforce`.

Ordinary traffic is not refused. The package's corpus of legitimate requests (searches,
support tickets, order fields shaped like personal data) is never refused with
everything at its defaults.

**Legitimate content that looks like an attack is.** A pattern cannot tell a person
quoting `UNION SELECT` from a person sending it. The package keeps a list of eleven
such pieces of ordinary content, and with nothing tuned, **enforce mode refuses six of
them**:

| Legitimate content | Refused? | Why |
|---|---|---|
| A search for "how to write a UNION SELECT in postgres" | **yes** | one high finding |
| A blog post containing a `<script>` snippet | **yes** | one high finding |
| A blog post that says `system("rm -rf /tmp/x")` | **yes** | one high finding |
| A blog post with `<img onerror=...>` as a tip | **yes** | one high finding |
| A support ticket that quotes a pasted SQL error | **yes** | one high finding |
| Documentation explaining `../../etc/passwd` | **yes** | two medium findings (3 + 3) |
| A relative path `reports/2026/../2025/q4.pdf` | no | one medium finding (3) |
| A Windows path `C:\inetpub\web.config` | no | one medium finding (3) |
| A link through a redirector | no | one medium finding (3) |
| "what does `{{ }}` mean in blade" | no | low: recorded, cannot block |
| `${price} placeholder syntax` | no | low: recorded, cannot block |

If your site lets people write about code (a CMS, a forum, a ticket system, a developer
documentation site), this matters to you. It is why enforcement starts in `monitor`:
that mode predicts **exactly** these refusals, and has been tested to. Run it for a week,
ask [`threat-detection:ready`](#is-it-safe-to-turn-on), and tune before you enforce:

- **Exempt the rich-text fields**, not the whole site. `safe_fields` (a field name) or
  `safe_paths` (a nested path such as `post.body`) take a field out of scanning
  altogether, and the same payload anywhere else is still refused.
- **Exclude one rule on one path**, for a pattern that is a false positive in a specific
  place: `threat-detection:exclude --rule=<id> --path='docs/*' --expires=30d`.
- **Mark the rest** as false positives from the dashboard, which excludes them for that
  path.
- **Keep content endpoints in `monitor`** with `monitor_paths` if you would rather
  watch them than tune them. Note that `content_paths` does not do this: it quiets low
  and medium findings, and a high one still counts.

## What a refused client sees

A page (or JSON, for clients that ask for it) with a **reference number**, nothing
else. Never the rule, the score or any part of the payload: each tells an attacker
how to reword the request until it passes, and a visitor can do nothing with them.
The reference is also the `X-Firewall-Request-Id` header, and it is stored on every
row the request wrote (`threat_logs.request_id`).

A request that is refused is **always written down**, past the logging floor and the
five-minute deduplication, so the reference a visitor quotes always leads to a row.
That is what makes false positives fixable: look it up, see the rule, exclude it.
(In `monitor` mode a request that would have been refused is written past the floor too.)

```php
'firewall' => ['response' => [
    'status' => 403,
    'message' => 'Request blocked.',
    'view' => 'errors.blocked',   // your own Blade view; given $requestId and $message
]],
```

## Bans

Each refusal is a strike. After `strikes` (3) within `window` (600 s) the address is
banned for `duration` (15 minutes), and **each earlier ban in the last 30 days
doubles it**, up to `max_duration` (24 hours). A banned address costs one lookup per
request, with no scanning, and is told when it may come back (`Retry-After`).
`threat-detection:purge` forgets bans that ended before its cutoff; bans still in force are never touched.

```bash
php artisan threat-detection:bans
php artisan threat-detection:ban 203.0.113.0/24 --for=7d --reason="Scraper"
php artisan threat-detection:unban 203.0.113.9
```

IPv6 clients are banned by their /64, which is what one subscriber owns. A ban is
seen by other servers within about 30 seconds, as the list is read from the cache.

### What automatic bans will never do

A ban takes a client off the air, so an automatic one refuses to act when it cannot
be sure it has the right client:

- **A private or reserved address.** Behind a load balancer that is not a trusted
  proxy, every request comes from a private address; banning it bans your whole site.
- **A Cloudflare edge address.** Same reason, one level up.
- **A whitelisted address.**
- **A visitor whose browser was used by another site.** Any page can put your URLs, with an
  attack in them, in its `<img>` tags. See below.
- **More than `max_per_window` (50) in ten minutes.** That is not fifty attackers; it
  is addresses being misread or an attack on the firewall. It stops, and logs why.
  Requests are still refused by score.

`threat-detection:doctor` also warns when you enforce while `TrustProxies` is `*`:
any client can then name its own address, so it can evade a ban or have a bystander
banned.

### Attacks sent through somebody else's browser

Browsers mark what one site makes them send to another (`Sec-Fetch-Site: cross-site`). An
attack that arrives that way, in an image, a frame or a prefetch, is refused and recorded
like any other, but its strikes are counted apart. Enough of them, or a run of broken links
to your site, refuse **that kind of request only**, for `duration`: the visitor can go on
using your site, and arriving from a link or returning from a payment page still works. It is
not a ban: it is not in the ban list, sends no alert, and does not lengthen a later ban.

An attacker can put the same header on their own requests. They gain nothing: those are
stopped after as many strikes as any other, and without the header they are banned.

Browsers send the header on HTTPS sites only, and Safari since version 16.4. Without it the
request counts as the visitor's own.

A ban applies to every path, including those in `skip_paths`. Strikes are counted in
Redis, Memcached or APCu, or else in your `database` or `file` cache
([Counters](operations.md#counters-and-the-flood-check)).

Two limits to know: bans apply to requests that **reach PHP** (static files Apache serves
itself are not refused, so for a network-level ban export the list to your firewall with
`threat-detection:export-fail2ban`), and a ban on an address shared by many people (a
university, a mobile carrier's NAT) refuses all of them, for as long as it lasts.

## Whitelists

`whitelisted_ips` has always meant "never scanned", and by default still does: nothing
is recorded and nothing is refused. With `THREAT_DETECTION_WHITELIST_MODE=inspect`
they are inspected and recorded but **never refused**, so a whitelisted address that
starts attacking (a compromised partner) stays visible.

`THREAT_DETECTION_BYPASS_IPS` skips an address entirely in either mode: a monitoring
probe, your own scanner.

## The emergency stop

If a rule starts refusing real customers, do not edit a config file and wait for a
deploy:

```bash
php artisan threat-detection:enforcement pause --for=2h
php artisan threat-detection:enforcement status
php artisan threat-detection:enforcement resume
```

A pause makes `enforce` behave as `monitor`: **detection and recording go on**, requests
just stop being refused. It lives in the cache, so every server sharing it stops at
once, and it can carry an expiry so it cannot be forgotten. If the cache cannot be
read, enforcement pauses itself and says so in the log.

## Failure policy

The firewall **fails open**: an exception anywhere in it lets the request through and
is logged.

| What fails | What happens |
|---|---|
| The log table, the queue | The request is still judged and, if it reaches the threshold, refused. An attack does not get through because the log was unwell. |
| The ban list (database and cache) | The last list that was readable is used; if there never was one, nobody is banned. |
| The counter backend | Nothing is counted, so nothing is banned automatically. Refusal by score continues. |
| The pause switch cannot be read | Enforcement pauses. |
| The block page cannot be rendered | A plain-text reference is sent. A refusal never becomes a 500. |
| Anything else in the firewall | The request is served. |

## Events

`RequestBlocked` is dispatched for every refusal, including those of an address that
is already banned, with the reason (`score`, `ban` or `blocklist`). Log rows are kept
to one per address and type; this is where every request shows. `IpBanned` is
dispatched when an address is banned, automatically or by hand.

## Alongside Cloudflare and Apache

The firewall complements the edge; it does not replace it. Cloudflare's WAF and rate
limits stop volumetric traffic before it reaches PHP. What this layer adds is what
only the application can see: decoded JSON, the signed-in route, application-specific
abuse. See [Behind Cloudflare and Apache](operations.md#behind-cloudflare-and-apache)
for getting the visitor's real address, which enforcement depends on.
