# Monitoring and alerts

What the firewall is doing, shown while it does it, and a message to a person when
it needs one. Four parts, each optional and each failing quietly rather than
slowing a request:

- [Traffic statistics](#traffic-statistics): requests, detections, refusals, bans and limits per minute
- [The live dashboard](#the-live-dashboard)
- [Alerts](#alerts) to Slack, a signed webhook and mail, and a [digest](#the-digest)
- [Cloudflare](#cloudflare) and [Prometheus metrics](#metrics)

## Traffic statistics

`threat_logs` keeps one row per address and type per five minutes, so it cannot
say how much traffic there was or how much of it was refused. Statistics can.

`FirewallMiddleware` adds one to a counter for each of `requests`, `detected`,
`blocked` (refused for its score), `banned` (refused because the address is banned),
`limited` (refused by a rate limit) and `would_block` (what enforcement would have
refused, in monitor mode), and one for each rule that fired. The counting happens
**after the response is sent**, in the counter backend (Redis, Memcached or APCu), so
it adds no database work to a request. Once a minute `threat-detection:rollup`
(scheduled for you) writes each finished minute to `threat_stats_minute`.

Needs a [counter backend](operations.md#counters-and-the-flood-check), the
scheduler, and the `create_threat_stats_minute_table` migration:

```bash
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
```

Without them nothing breaks. The charts are empty and `threat-detection:doctor`
says which piece is missing, including when the scheduler has stopped running the
rollup.

- The rollup is **idempotent**: running it twice, or after a gap, never counts a
  minute twice. After an outage it recovers up to fourteen minutes; older
  minutes are lost, which is the price of not holding a counter forever.
- Rows older than `stats.retention_days` (30) are deleted by the rollup, except the one a
  day (`watching`) that shows [the firewall was recording](enforcement.md#is-it-safe-to-turn-on). The running
  totals the metrics endpoint reads are kept.
- A request counts at most once for each measure. A request refused by the firewall
  is `requests` and `blocked`, not `detected` twice.
- Turn it off with `THREAT_DETECTION_STATS=false`.

## The live dashboard

The dashboard gets a **Firewall** section at the top. It needs the `viewThreatDetection`
gate like the rest of the page, and shows:

- the mode in effect (off, monitor, enforcing, or paused), and what is missing
  (no counter backend, no alert channel);
- the last hour's requests, detections, refusals, limits, bans and "would refuse";
- a 24-hour chart, the active bans, and the rules that fired most;
- a **live feed** of detections, polled every three seconds. It asks only for what is
  newer than the last row it holds, answers `304` with no body when nothing is, and
  **stops while the browser tab is hidden**, so an open dashboard nobody is looking at
  costs the server nothing.

Two buttons need `manageThreatDetection`, because they change what happens to real
visitors, and both ask first: **Unban** and **Pause enforcement for 1 hour** (the
dashboard's emergency stop; `threat-detection:enforcement` does the same from a
shell). Both are written to the application log with the user who pressed them. The
feed shows the address, rule label, severity and action. It shows no payload.

The endpoints behind it are listed in [Dashboard and API](dashboard-and-api.md#endpoints).

## Alerts

| Kind | When | By default |
|---|---|---|
| `ban` | an address was banned | sent |
| `abuse` | brute force, credential stuffing or a distributed login attack was detected | sent |
| `digest` | the scheduled [summary](#the-digest) | sent when enabled |
| `detection` | every high-severity detection | **off**: a public site gets thousands |

Choose the kinds with `alerts.on`. A message carries an address, a rule's name, a
severity and a reference id that matches the `request_id` in the log. **Never a
payload and never a username.**

| Channel | Set up with | Minimum severity |
|---|---|---|
| Slack | the existing `notifications` block (enabled, and a webhook) | `alerts.slack.min_severity`, `medium` |
| Webhook | `THREAT_DETECTION_ALERT_WEBHOOK`, and a secret | `alerts.webhook.min_severity`, `medium` |
| Mail | `THREAT_DETECTION_ALERT_MAIL`, a comma-separated list | `alerts.mail.min_severity`, `high` |

Slack keeps its own message for `detection`, so it never receives those twice. It
sends nothing unless `notifications.enabled` is true, as before.

Alerts are sent **after the response**, or from the queue when
[the queue is enabled](operations.md#queueing). A channel that is down, slow or
refusing is logged (with its URL removed) and skipped; the others still go. A
queued alert carries the channel's name, not its URL or secret, because a queue
stores its payload.

### The throttle

A botnet is a thousand addresses, and each is its own ban. For each channel and
each kind, after `alerts.throttle.limit` messages (5) in `alerts.throttle.window`
seconds (600) the rest are dropped, and the first one dropped is replaced by one
message that says so. The digest reports how many were held back. The detections
themselves are never throttled: they are all in the log.

### The webhook

A POST with a JSON body and a signature header:

```
X-Threat-Detection-Signature: t=1766040000,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd
```

`v1` is the hex HMAC-SHA256 of `"<t>.<body>"` with `THREAT_DETECTION_ALERT_WEBHOOK_SECRET`.
The receiver should recompute it from the **raw** body, compare with a constant-time
function, and refuse a `t` more than five minutes from its own clock (which is what
stops a captured message being sent again). The package does exactly this in
`WebhookChannel::verify()`, which you can call from a Laravel receiver:

```php
use Dhanush167\ThreatDetection\Alerts\WebhookChannel;

abort_unless(
    WebhookChannel::verify(
        (string) config('threat-detection.alerts.webhook.secret'),
        $request->getContent(),
        (string) $request->header('X-Threat-Detection-Signature'),
    ),
    401
);
```

With no secret the request is not signed, and `threat-detection:doctor` warns.

### The digest

`THREAT_DETECTION_DIGEST=true` schedules `threat-detection:digest`, hourly by default
(`alerts.digest.minutes`). It sends the last period's counts, the rules that fired
most, the active bans and how many alerts were held back, and **sends nothing when
nothing happened**. `--force` sends anyway, `--minutes=` changes the period. Like
the statistics, it needs the scheduler.

## Cloudflare

Cloudflare refuses a request before it reaches your server; this package knows who
deserves it. `threat-detection:edge-sync` copies the long bans to a Cloudflare **IP
List**, and a rule you write once in Cloudflare ("IP Source Address is in list
`threat-detection`" then Block) does the refusing.

1. In Cloudflare, create an account-level IP List and a custom rule that blocks it.
2. Create an API token with only **Account Filter Lists: Edit**.
3. Set `THREAT_DETECTION_CLOUDFLARE_TOKEN`, `THREAT_DETECTION_CLOUDFLARE_ACCOUNT`,
   `THREAT_DETECTION_CLOUDFLARE_LIST` (the account id and list id are 32 hexadecimal
   characters), and then `THREAT_DETECTION_CLOUDFLARE_SYNC=true`.
4. `php artisan threat-detection:edge-sync --dry-run` shows what it would do.

It is off by default, because it is the one place the package changes something
outside your own server. Once on, the scheduler runs it every five minutes.

It **reconciles**: it reads the list, compares it with the bans that last at least
`edge.cloudflare.min_ban_minutes` (60), and adds and removes the difference. A missed
run or a failed request is repaired by the next one, and a ban that is lifted or
expires leaves the list within about five minutes.

What it will not do:

- **Touch an entry it did not add.** Only entries whose comment starts with
  `threat-detection` are ever removed, so a list you also edit by hand is safe.
- **Send an address that must not be blocked.** Private and reserved addresses are
  skipped, and so is any Cloudflare edge address (or a range containing one), which
  would block the proxy and every visitor behind it.
- **Remove most of what it owns in one go.** If more than half of its entries (and
  at least ten) would go, it stops and says why, because an empty ban table after a
  bad restore looks exactly like a clean sync. `--force` allows it.
- **Exceed `edge.cloudflare.max_items`** (5,000), keeping permanent bans first.

To stop syncing, set `THREAT_DETECTION_CLOUDFLARE_SYNC=false` and run
`threat-detection:edge-sync --remove-all`, which takes every entry this package added
off the list (and nothing else). Otherwise they stay there.

Cloudflare applies list changes asynchronously and runs **one at a time per
account**, so a run makes one change of up to 500 entries, removals first, and
carries on at the next run. A change refused because the last is still running is
reported as "waiting", not as a failure. The token travels only in an
`Authorization` header to `api.cloudflare.com`, and is never written to a log.

## Metrics

A Prometheus endpoint, **off by default**:

```env
THREAT_DETECTION_METRICS=true
THREAT_DETECTION_METRICS_TOKEN=<at least 32 random characters>
```

`GET /threat-detection/metrics` (`metrics.path`) answers a matching
`Authorization: Bearer` token and nothing else: `404` while it is off, with no
token set, or (when `metrics.allowed_ips` is not empty) from another address, and
`401` for a wrong token. Narrow it to your monitoring server with `allowed_ips`.

```
threat_detection_requests_total
threat_detection_detected_total
threat_detection_blocked_total
threat_detection_banned_total
threat_detection_limited_total
threat_detection_would_block_total
threat_detection_rule_hits_total{rule="942100"}
threat_detection_active_bans
threat_detection_mode{mode="enforce"}
threat_detection_enforcement_paused
threat_detection_last_rollup_timestamp_seconds
```

No address, path or username is ever a label, and `rule` is limited to the twenty
most frequent rules, so a scanner cannot make the series grow. Counters are running
totals since statistics began; use `rate()`. Alert on
`time() - threat_detection_last_rollup_timestamp_seconds > 300`: the scheduler has
stopped.
