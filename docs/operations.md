# Operations

Running the package day to day: commands, alerts, events, retention, queueing,
and acting on what it finds.

## Artisan commands

```bash
php artisan threat-detection:doctor
php artisan threat-detection:ready
php artisan threat-detection:stats
php artisan threat-detection:purge --days=30
php artisan threat-detection:enrich --days=7
php artisan threat-detection:export-fail2ban --level=high --since=24h --min-hits=5
php artisan threat-detection:export-blocklist --format=nginx --since=7d
```

| Command | Options | Does |
|---|---|---|
| `threat-detection:doctor` | none | Checks that detection is installed, wired up and recording. Prints the exact fix for each problem and exits non-zero on a real failure, so it is safe in CI or a deploy step. |
| `threat-detection:ready` | `--days=7` | Answers "can I turn blocking on?": who would have been refused, who of them may be a real visitor and the command that lets them through, then yes or not yet. With blocking on, it looks at who was refused. Exits 0 only when there is nothing to look at. See [Is it safe to turn on?](enforcement.md#is-it-safe-to-turn-on). |
| `threat-detection:stats` | none | Summary table: recorded detections, severities, top addresses. The count is *rows*, not attempts, because repeats within five minutes are deduplicated. |
| `threat-detection:purge` | `--days=30` | Deletes rows older than that, after asking for confirmation. It also removes [actor signals](ai-threats.md#actor-signals) older than their own, shorter `retention_days`. |
| `threat-detection:enrich` | `--days=7`, `--force` | Adds country, city, ISP and cloud provider to rows. See [Geo-enrichment](#geo-enrichment). |
| `threat-detection:export-fail2ban` | `--level=`, `--since=24h`, `--min-hits=1`, `--format=fail2ban\|plain`, `--jail=threat-detection` | By default one `fail2ban-client set <jail> banip <ip>` line per address, with a comment header, to review and run as root; `--format=plain` gives one address per line. |
| `threat-detection:export-blocklist` | `--level=`, `--since=24h`, `--min-hits=1`, `--format=plain\|csv\|nginx\|apache` | Addresses as `deny` directives, CSV or plain text. |
| `threat-detection:rules` | `--id=`, `--source=`, `--severity=`, `--search=`, `--disabled`, `--json` | Lists the [detection rules](rules.md) with their ids, severity and paranoia level; `--id` shows one in full, with its pattern. |
| `threat-detection:enforcement` | `status\|pause\|resume`, `--for=` | Shows the firewall mode, or pauses enforcement (detection and recording go on) and resumes it. The emergency stop; see [Enforcement](enforcement.md#the-emergency-stop). |
| `threat-detection:unlock` | `--ip=`, `--user=` | Lifts a failed-login lock: for one address trying one username, for an address locked for trying too many usernames, or clears the count of addresses that failed for one username. See [Limits](rate-limiting.md#when-a-customer-is-locked-out). |
| `threat-detection:ban` | `<address>`, `--for=`, `--permanent`, `--reason=` | Bans an address or CIDR range. It must be asked how long. |
| `threat-detection:unban` | `<address>` | Lifts the bans on an address or range. |
| `threat-detection:bans` | `--all`, `--json` | Lists the bans in force with the time each has left and how many requests it has refused. |
| `threat-detection:exclude` | `--rule=`, `--label=`, `--path=`, `--route=`, `--expires=`, `--reason=`, `--list` | Excludes one rule (or a label) from detection, optionally for one path, one route, or a limited time. See [Exclusions by rule](rules.md#exclusions-by-rule). |
| `threat-detection:rollup` | `--if-ready` | Writes the minutes that have ended from the counters into `threat_stats_minute`. The scheduler runs it every minute; `--if-ready` makes it quiet when there is no counter backend or table. See [Monitoring](monitoring.md#traffic-statistics). |
| `threat-detection:digest` | `--minutes=`, `--force` | Sends a summary of the last period to the alert channels, and nothing when nothing happened. See [Monitoring](monitoring.md#the-digest). |
| `threat-detection:edge-sync` | `--dry-run`, `--force`, `--remove-all` | Makes the Cloudflare IP List match the long bans. See [Monitoring](monitoring.md#cloudflare). |

### What the doctor checks

The failures it looks for are the ones that look identical to "no attacks":

- detection is enabled for this environment;
- every column the writer needs exists (a missing one discards **every**
  detection) and the columns the dashboard reads;
- the exclusion-rules table exists;
- the middleware is applied, and whether it is **global** (otherwise probes for
  paths you do not serve are never seen);
- your published config is not missing options added since;
- none of your custom patterns shadow a built-in one;
- flood counting has a backend that works (Redis, Memcached or APCu), and an HTTP
  client is installed if you use enrichment or Slack;
- `threat_logs` has the indexes the time-window queries need, and the columns that record which rule fired and the request's anomaly score;
- exclusion rules can be scoped by rule, route and expiry, and are audited;
- every rule loaded (your own `rules.paths` files included) is valid, and none of them is skipped;
- the bundled Cloudflare IP list is not stale;
- Laravel's own CSRF protection covers every session-based route that changes
  state, and no exclusion switches it off for everything;
- in production, the session cookie is `secure`, `http_only` and `same_site`;
- the dashboard and API are not exposed by an undefined gate or an API with no
  authenticating middleware;
- `TrustProxies` is not at `*` while IP decisions depend on it;
- rate-limit policies parse, a login path matches a real `POST` route (the usual reason login protection protects nothing), and a counter backend exists for all of it;
- no route that accepts a `POST` is covered by `skip_paths` (a published config may still list `livewire/*`);
- the firewall's mode, and in enforce mode that `FirewallMiddleware` is actually the registered middleware, that enforcement is not paused, and that bans can be counted and remembered;
- retention is configured to something sensible.

### Exports

The exports never include an address on `whitelisted_ips`, and rows you marked
as false positives neither produce a ban nor count toward `--min-hits`. A
private or reserved address is still exported, since some installs mean to ban
internal clients, but the file then opens with a `# WARNING` comment naming it.
The usual cause is a proxy that `TrustProxies` does not know about, where every
request appears to come from the proxy and banning it blocks everyone.

```bash
# nginx: deny directives
php artisan threat-detection:export-blocklist --format=nginx > /etc/nginx/blocklist.conf

# fail2ban: one `fail2ban-client set … banip …` line per address; read it, then run it as root
php artisan threat-detection:export-fail2ban --level=high --since=24h --min-hits=5 > ban.sh

# a plain list, one address per line, for your own tooling
php artisan threat-detection:export-fail2ban --format=plain > banlist.txt
```

## Acting on the data

`ThreatDetectionMiddleware` never blocks a request. The package's own enforcement
is [`FirewallMiddleware`](enforcement.md), which is opt-in and starts in `monitor`
mode; this section is for acting on the data yourself.

The exports above feed the enforcement you already run (fail2ban, nginx, an edge
WAF), which is the right place to stop floods because it stops them before PHP
starts. Where there is nothing to feed (shared hosting, a PaaS, a container behind a
load balancer you do not control), the package exposes its *decisions*, and you can
write the refusal yourself. Enforcement code that lives in your application is code
you can read, test and switch off.

```php
// app/Http/Middleware/EnforceThreatDecisions.php
namespace App\Http\Middleware;

use Closure;
use Dhanush167\ThreatDetection\Facades\ThreatDetection;
use Illuminate\Http\Request;

class EnforceThreatDecisions
{
    public function handle(Request $request, Closure $next)
    {
        $ip = (string) $request->ip();

        // Static operator denylist (config: blocklisted_ips). CIDR is
        // supported; whitelisted_ips wins on overlap.
        if (ThreatDetection::isBlocklisted($ip)) {
            abort(403);
        }

        // Volumetric flood: refuse over-threshold clients until the window resets.
        if (ThreatDetection::isDdosThresholdExceeded($ip)) {
            return response('Too Many Requests', 429, [
                'Retry-After' => (string) config('threat-detection.ddos.window', 60),
            ]);
        }

        return $next($request);
    }
}
```

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware) {
    $middleware->prepend(\App\Http\Middleware\EnforceThreatDecisions::class);
})
```

Notes:

- The denylist is **static and operator-maintained**. Nothing in the package
  adds to it.
- The flood counter counts only requests that reached detection (skipped
  paths, whitelisted addresses and disabled environments are never counted). It
  needs a cache driver with an atomic increment (Redis or Memcached), or APCu, and stays
  at `0` on `file`, `database` and `null`, where detection of floods is
  switched off and says so once in the log.
- Do not `abort()` from an event listener. Listeners run inside the
  middleware's fail-open `try`/`catch`; refusal belongs in your own middleware.

### Before you enforce on an IP address

Everything above keys off `$request->ip()`. Behind a load balancer, CDN or
reverse proxy, that is the *client* only when Laravel is told which proxies to
trust. If it is not, two things go wrong at once: every request appears to come
from the proxy, so a denylist entry blocks all your traffic or none of it, and,
if the application trusts a forwarded header it should not, an attacker sets
`X-Forwarded-For` and walks past the blocklist.

The same applies to `whitelisted_ips`, in the direction that matters more: a
whitelisted address is never scanned, so if an attacker can set the address the
application sees, nothing they send is recorded. And if the whitelist covers
your proxy's own address while `TrustProxies` is not set, *every* request is
skipped.

Check `trustProxies(...)` in `bootstrap/app.php` before relying on either;
`threat-detection:doctor` warns when IP decisions sit behind `TrustProxies` at
`*`.

### Behind Cloudflare and Apache

The whole setup, layer by layer (the address, closing the origin, Apache limits,
PHP-FPM, the Cloudflare rules that complement this package), is in
[Behind Cloudflare, on Apache](cloudflare-apache.md). In short:

The package resolves the client address itself
(`ThreatDetection::clientIp($request)`), and you should use that, not
`$request->ip()`, in your own enforcement code.

- **Off by default.** Set `THREAT_DETECTION_CLOUDFLARE=true` if, and only if, the
  site is behind Cloudflare. Until then `CF-Connecting-IP` is never used.
- When it is on and the TCP connection comes from a Cloudflare range, the address in
  `CF-Connecting-IP` is used.
- From anywhere else that header is **ignored**. A client that reaches your
  origin directly cannot impersonate a whitelisted address with it.
- When neither applies, `$request->ip()` is used, as before.

A Cloudflare address is not proof that a request came through *your* zone: a Worker in
anyone's account can connect to your origin and name any visitor address it likes. Set
`THREAT_DETECTION_CLOUDFLARE_SECRET` as well, as described in
[Prove a request came through your zone](cloudflare-apache.md#prove-a-request-came-through-your-zone);
`doctor` warns until you do.

The list of Cloudflare ranges ships with the package and is dated; `doctor`
warns when it is more than 180 days old. To use a fresher one, set
`proxy.cloudflare.ranges` to an array of CIDRs from
[cloudflare.com/ips](https://www.cloudflare.com/ips/).

This only decides who to *believe*. It does not stop anyone connecting to your
origin, so also:

1. **Close the origin to everyone except Cloudflare** (Cloudflare Tunnel, Authenticated
   Origin Pulls with your own certificate, or firewall rules).
2. **Optionally make Apache report the right address too** with `mod_remoteip`,
   so access logs and fail2ban see the visitor:

   ```apache
   RemoteIPHeader CF-Connecting-IP
   RemoteIPTrustedProxy 173.245.48.0/20 103.21.244.0/22 # ...and the rest of the ranges
   ```

IPv6 clients are counted by their /64, not by single address. A subscriber owns
a whole /64 and can change address on every request, so a counter on the full
address never reaches its threshold.

### Counters and the flood check

Two kinds of thing are counted, and they need different things from a store:

- **Every request**: the flood check and the traffic statistics. That needs a store many
  requests can increment at once, cheaply: Redis, Memcached or APCu.
- **Events**: failed logins, strikes towards a ban, scanner hits, the rate limits you
  configure, alerts. These are few, so any cache will do, including Laravel's default
  `database` cache.

`THREAT_DETECTION_COUNTER_DRIVER` chooses:

| Value | Every request | Events | Notes |
|---|---|---|---|
| `auto` (default) | Redis or Memcached if that is your cache, else APCu if installed, else nothing | The same, else your `database` or `file` cache | Says once in the log when requests are not counted. |
| `cache` | Your default cache store, whatever it is | The same | On `database` this adds several queries to every request; `file` loses updates under load. |
| `apcu` | APCu | APCu | One server's worth of traffic; each server in a fleet counts its own. |
| `none` | Nothing | Nothing | No flood check, bans by repetition, login lock or rate limits. |

On the `database` cache event counts are exact and cost a few queries each: a rate limit
costs about what Laravel's own `throttle` does there. On the `file` cache, hits that land
in the same instant can be counted as one, so a lock may come a few attempts late.

On Apache without Redis, enable APCu (`apcu.so`, `apc.enabled=1`) and leave the
default. Counter keys are prefixed `threat-detection:` so they cannot collide
with your own cache keys, and IPv6 clients are counted by their /64.

`threat-detection:doctor` reports which backend is in use.

## Events

Both events are dispatched from inside the detection middleware's fail-open
guard, so a listener that throws cannot break the request.

```php
use Dhanush167\ThreatDetection\Events\DdosThresholdExceeded;
use Dhanush167\ThreatDetection\Events\ThreatDetected;
use Illuminate\Support\Facades\Event;

Event::listen(ThreatDetected::class, function (ThreatDetected $event) {
    // $event->threatLog (array: the stored row), $event->ipAddress, $event->threatLevel
});

Event::listen(DdosThresholdExceeded::class, function (DdosThresholdExceeded $event) {
    // $event->ipAddress, ->requestCount, ->threshold, ->windowSeconds
});
```

`ThreatDetected` fires for each confirmed detection, so use it to feed a SIEM,
a chat channel or a ban store. `DdosThresholdExceeded` is throttled to once per
address per deduplication window, so a flood cannot drown your listeners.

## Slack alerts

```env
THREAT_DETECTION_NOTIFICATIONS=true
THREAT_DETECTION_SLACK_WEBHOOK=https://hooks.slack.com/services/…
THREAT_DETECTION_SLACK_CHANNEL=#threat-alerts
```

Alerts go out for the severities in `notifications.notify_levels` (`['high']`
by default). They are a plain POST to the webhook with the Laravel HTTP client,
so no extra Slack package is needed; `composer require guzzlehttp/guzzle` if
your application does not already have it. Request-controlled text is escaped
before it goes into the message.

The POST times out after 3 seconds (2 to connect), and at most
`notifications.max_per_minute` alerts (20 by default) are sent a minute. A
botnet is many addresses, each of which is its own detection, and uncapped that
is a webhook call per address. Alerts over the cap are skipped and one warning
is logged; the detections themselves are still recorded. The cap needs a
[counter](#counters-and-the-flood-check); without one, alerts are not capped.

## Queueing

By default a detection is written synchronously with one insert. To take the
write out of the request:

```env
THREAT_DETECTION_QUEUE=true
THREAT_DETECTION_QUEUE_CONNECTION=redis
THREAT_DETECTION_QUEUE_NAME=threat-logs
```

That dispatches a `StoreThreatLog` job (3 attempts, back-off of 10 s then 30 s)
and needs a running worker. Detection still happens inside the request; only the
write moves. If the queue cannot accept the job, the row is written directly and
one warning is logged, so a queue outage does not lose detections. Payloads are
masked before they are queued, and the Slack webhook URL is read from config when
the job runs instead of being stored in it.

**Without the queue**, the write still leaves the visitor's clock:
`THREAT_DETECTION_DEFER_WRITES` (on by default) runs the insert and the Slack
call after the response has been sent, for medium and low detections (the
volume: probes, scanners, bots). A **high** detection is always written before
the response, because a request that kills the process would otherwise take its
own evidence with it. This helps on PHP-FPM and Octane; on
`mod_php` the response cannot be released early, so it is harmless but no faster
(use the queue there). Your own calls to `ThreatDetection::detectAndLogFromRequest()`
write before they return. A failed deferred write is logged and the types are
not marked as logged, so the next request retries, as before.

## Retention

The table holds addresses, URLs, user agents and fragments of request bodies,
which are personal data in many jurisdictions, so retention is **on by
default**: rows older than 90 days are purged nightly at 02:00.

```env
THREAT_DETECTION_RETENTION=true
THREAT_DETECTION_RETENTION_DAYS=90
```

It needs Laravel's scheduler (a `schedule:run` cron entry); without that,
nothing is purged. The days value must be a whole number, 1 or more: anything
else schedules no purge (rather than purging everything) and `doctor` reports
it. Set `THREAT_DETECTION_RETENTION=false` to keep everything.

## Geo-enrichment

`threat-detection:enrich` is the only feature that sends data off your server,
and only when you run it. Each address is looked up at
`THREAT_DETECTION_GEO_ENDPOINT` (about 43 requests a minute, to stay under
ip-api.com's free limit), and the answer is written into your database and shown
on the dashboard.

Be aware of two things:

- **Disclosure.** The attacking addresses you look up go to a third party.
- **HTTPS.** The default endpoint is `https://ip-api.com/json`, because over
  cleartext an on-path observer could read the addresses and forge the replies.
  ip-api.com's *free* tier does not answer over HTTPS, so on the free tier the
  command fails, loudly: it reports how many lookups succeeded and exits non-zero
  when none did. It never falls back to cleartext, since anyone who can block the
  HTTPS request would otherwise get the plain one for free. If you accept the
  disclosure on the free tier, set the endpoint to `http://ip-api.com/json`
  explicitly; if you hold a key, use `https://pro.ip-api.com/json`. Any
  provider returning `countryCode`, `country`, `city`, `isp` and `org` works.

Set `THREAT_DETECTION_HOME_COUNTRY` (for example `US`) to have `is_foreign`
populated; unset, nothing is flagged foreign.

## Going to production

1. **Run the migrations** (`vendor:publish --tag=threat-detection-migrations`
   then `migrate`). Re-publishing is safe: migrations already published are
   skipped.
2. **Register the middleware globally** so probes are seen
   ([why](detection.md#probes)).
3. **Define the gates** if you enabled the dashboard or API.
4. **Check `TrustProxies`** if you whitelist, blocklist or enforce on addresses.
5. **Run `php artisan threat-detection:doctor`** and clear what it reports.
6. **Pick a mode and tune** ([Tuning](tuning.md)). Leave `balanced` unless you
   have a reason.
7. **Keep retention on**, and make sure the scheduler runs.
8. **Set a request-size limit at your web server** (`client_max_body_size` in
   nginx, `LimitRequestBody` in Apache). It is the only thing that bounds what
   is read at all; see [Security model](security-model.md).
9. **Use a shared cache** (Redis or Memcached) if you run more than one web
   server, so the deduplication window and the flood counter are shared.
