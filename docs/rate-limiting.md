# Limits and automated abuse

What a single request cannot show: a client that is too fast, a login being guessed
at, a scanner walking the site. These look at behaviour over time.

Everything here **counts in every mode but acts only in `enforce`**
([Enforcement](enforcement.md)). In `monitor` mode the same thing is recorded with
`action_taken = would_block`, so you can see what it would have done before it does it
to anyone. The counts live in Redis, Memcached or APCu when you have one, and otherwise in
your `database` or `file` cache ([Counters](operations.md#counters-and-the-flood-check)).

Paths here are matched as the router matches them, so `/%6Cogin` is `login`.

## An address everyone shares

A limit or lock counted by address is only as good as the address. Behind a load
balancer that is not a trusted proxy, every visitor arrives from the balancer's private
address; behind Cloudflare without its header, from an edge address. Refusing that
address would refuse everybody, so on a **private, reserved or Cloudflare edge
address** a per-address rate limit or login lock is recorded as `would_block` and the
request is let through. A warning in the log says which address and what to fix
(trust the proxy in `TrustProxies`). Bans already work this way.

Limits that do not count by address (`by` => `user` or `field:...`) are enforced as
usual. For an intranet application whose clients really do have private addresses, set
`firewall.bans.allow_private` to `true`.

## Rate limits

Laravel's own `throttle` middleware stays the right tool for most routes. These limits
exist for what a firewall needs from one: an IPv6 client is **one client** (counted by
its /64, not by each of the 2^64 addresses it can rotate through), the address behind
Cloudflare is the one counted, a limit can count by a **field of the request**, and a
breach is recorded, can be watched in monitor mode and is shown with everything else.

```php
// config/threat-detection.php
'limits' => ['policies' => [
    'api'    => ['limit' => 120, 'per' => 60,  'by' => 'ip',   'paths' => ['api/*']],
    'search' => ['limit' => 20,  'per' => 60,  'by' => 'ip',   'paths' => ['search']],
    'signup' => ['limit' => 5,   'per' => 3600, 'by' => 'ip',  'paths' => ['register'], 'methods' => ['POST']],
    'reset'  => ['limit' => 3,   'per' => 3600, 'by' => ['ip', 'field:email'], 'paths' => ['forgot-password']],
    'export' => ['limit' => 10,  'per' => 3600, 'by' => 'user'],
]],
```

| Key | |
|---|---|
| `limit`, `per` | This many requests per this many seconds. |
| `by` | `ip` (the client's address, IPv6 by /64), `user` (the signed-in user), `field:<name>` (a request field, such as the username on a reset form), or a list of them: the limit is then per *combination*. |
| `paths`, `methods` | `fnmatch` patterns, and HTTP methods; both default to everything. |

A policy that counts by `user` needs to know who that is, which the global firewall
middleware (it runs before the session) cannot. Apply it where the user is known:

```php
Route::middleware(['auth', 'threat-detection.limit:export'])->group(function () { ... });
```

The window **slides**. A fixed window ("100 a minute, reset on the minute") lets a client
send 100 in the last second of one minute and 100 in the first of the next. Here the
count is the current window plus the earlier one weighted by how much of it still
overlaps, so there is no such seam. A refused client gets a `429` with a `Retry-After`
worked out from the count, not guessed; one that stops for a window is clear. Every
request is counted, refused ones included, so a client that keeps hammering stays limited
until it stops.

A policy with a mistake in it (a missing `limit`, an unknown `by`) is skipped and named
in the log. A limit that counted the wrong thing would be worse than none.

**What a policy costs.** Each policy that applies to a request is two counter operations
(one increment, one read). Measured against an in-process cache that is roughly 0.1 to 0.15 ms
a policy; against Redis it is two network round trips, so budget about a millisecond a policy
on a busy path. With no policies configured, which is the default, it is nothing. Scope a policy
to the paths that need it (`paths`) rather than to everything.

## Login protection

Counts **failed logins** from Laravel's own `Failed` event, and locks login attempts for
`lockout` seconds (default 5 minutes). Three different attacks leave three different
marks, and counting failures per address catches only one of them:

| Attack | What it looks like | What happens |
|---|---|---|
| **Brute force** | One address, one username, many passwords | After `max_failures` (5) for that (address, username), that address is locked out of **that username** |
| **Credential stuffing** | One address, a list of usernames, one try each. No pair fails twice, so a per-pair count never moves | After `max_usernames` (10) different usernames fail from one address, that address is locked out of **logging in at all**, and it earns a strike towards a ban |
| **Distributed** | Many addresses, one username | After `max_addresses` (10), it is **recorded and announced and nobody is locked**: locking the account would let an attacker lock out its owner |

Only failures count. A customer who types the right password is never a mark against
anyone, and a success clears that customer's failures. A locked client gets a `429`
before the controller is reached, so it cannot go on guessing.

Set it up by telling it where your login is:

```php
'limits' => ['auth' => [
    'paths'  => ['login', 'api/login'],        // POST (see 'methods'); every login URL you have
    'fields' => ['email', 'username'],         // which request field names the user
]],
```

`threat-detection:doctor` warns when a configured path matches no `POST` route, which is
what a custom login URL looks like when this has not been told about it.

Usernames are **hashed** before they touch the counter backend, and are not stored in the
log. The `LoginAbuseDetected` event carries the username so that you can warn the account's
owner or ask for a second factor; that is personal data, and yours to handle.

### When a customer is locked out

Someone in an office where a dozen colleagues forgot their passwords on the same morning
can trip the stuffing lock for everyone behind that address. Lift it:

```bash
php artisan threat-detection:unlock --ip=203.0.113.9                       # the address, for stuffing
php artisan threat-detection:unlock --ip=203.0.113.9 --user=ann@example.com   # one address and username
php artisan threat-detection:unlock --user=ann@example.com                 # the distributed-attack count
```

The lock also ends on its own after `lockout` seconds.

## Scanners

A scanner does not send an attack so much as a great many guesses, most of which 404. No
single request is an attack, and the pattern rules are right not to treat one as such. The
signal is the **count**:

- `not_found`: this many `404` responses from one address inside `window` seconds
  (30 in 60), counted on the *response*, since only the application knows it said "no such
  page";
- `probes`: this many requests for paths on the probe list (`/.env`, `/wp-admin`) inside
  `probe_window` seconds (5 in 300).

An address that crosses either is **banned** (with all the safeguards of
[automatic bans](enforcement.md#what-automatic-bans-will-never-do): never a private
address, a Cloudflare edge address or a whitelisted one) and recorded once as
`Scanner Behaviour`. Requests for `skip_paths` (your assets) are not counted, and broken links to
your site on somebody else's page [do not ban](enforcement.md#attacks-sent-through-somebody-elses-browser)
whoever looks at it. On your own they do: a page with more missing images than `not_found`
bans its visitors, so repair the page or raise the number before you enforce.

## Search-engine crawlers

A crawler follows every stale link it has ever seen, and does so fast, so it trips
exactly the counters that catch a scanner. Banning it removes your site from search
results. But a User-Agent is whatever the client says, and trusting it hands every scanner
a way out.

So a client that **claims** to be Googlebot, Bingbot, Applebot, YandexBot or Baiduspider
(`limits.bots.allow` to change the list) is checked the way the search engines document:
its address must resolve *back* to a host under the engine's domain, and that host name
must resolve *forward* to the same address. An attacker controls their own reverse DNS but
not googlebot.com's forward records.

The check is **never in the request path**: a resolver can stall for seconds and PHP has no
per-call timeout. A cached verdict is used; with none, the client gets the benefit of the
doubt *for that one request* and is verified after the response has been sent, once per
address per day (a failed check is remembered for an hour, so a crawler whose DNS was
briefly wrong recovers). A forged Googlebot gets one free request per address per hour.

The check is bounded, because a lookup holds a PHP worker for as long as the resolver takes
and an attacker runs the reverse DNS for their own addresses: only
`limits.bots.max_lookups_per_minute` (30) are started across the whole application, and when
that is spent a claimed crawler is treated as any other client until there is room. A real
crawler is verified as soon as there is.

A verified crawler is exempt from the **rate limits and the scanner counters only**. An
attack in its request is still an attack: this never excuses a payload.

## What a User-Agent can and cannot do

A scripted client, a headless browser and a crawler are worth **recording**, and they add
to the request's anomaly score. But a User-Agent is the weakest evidence there is, and your
monitoring tool and your API clients look exactly like a scripted one, so **a low or medium
User-Agent finding never refuses a request by itself**. It counts towards a block only when
something else (a payload, a probe) already does. A declared attack tool (`sqlmap`, `nikto`,
`nuclei`) is a high finding and does block on its own; if you scan your own site with one,
put your scanner's address in `bypass_ips`.

## What it records

Each of these appears in the log (and the dashboard, and the exports) like any other
detection, and is deduplicated like any other, with the type `[limits] …`. Excluding one, or
marking it as a false positive, **only keeps it out of the log: the limit goes on refusing**.
If a limit stops real visitors, change its numbers.

| Label | When | `action_taken` |
|---|---|---|
| `Rate Limit Exceeded` | a client went over a policy | `blocked` / `would_block` |
| `Login Locked` | a locked client tried to log in | `blocked` / `would_block` |
| `Brute Force Login Attempt` | the brute-force threshold was crossed | `blocked` / `would_block` (later attempts) |
| `Credential Stuffing` | the stuffing threshold was crossed (high) | `blocked` / `would_block` (later attempts) |
| `Distributed Login Attack` | many addresses failed for one username | `logged` |
| `Scanner Behaviour` | an address walked the site | `blocked` / `would_block` |

Nothing in these requests matched a rule, so `payload` holds only what tells a browser from a
script: `Sec-Fetch-Site` or `Upgrade-Insecure-Requests`, if one was sent.
[`threat-detection:ready`](enforcement.md#is-it-safe-to-turn-on) uses it to tell a limit that
stops scripts from one that is too low for people.

Rows are one per address and type per five minutes. The events carry every request:
`RateLimited` for each request over a limit, `LoginAbuseDetected` when a login threshold is
crossed, `RequestBlocked` and `IpBanned` as before.

## Failure policy

As everywhere in the firewall, it **fails open**. The login listener runs inside Laravel's
authentication, so it swallows every error: it must never be the reason a customer cannot
log in. With counting switched off, or the cache down, nothing is counted and requests are
still scanned. A DNS failure means the crawler is
counted like any other client. A broken policy is skipped.
