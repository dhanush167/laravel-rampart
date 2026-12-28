# Configuration

Everything works without publishing the config. Publish it when you want to
change something other than an environment variable:

```bash
php artisan vendor:publish --tag=threat-detection-config
```

> **Config is merged one level deep.** Laravel merges a package's config by top-level key, and a key you define replaces the package's whole value for it. If you
> add `'probe_tracking' => ['enabled' => true]` by hand, the shipped probe paths
> and the AI pack are gone, not merged. Publish the whole file and edit it, or
> override a single key by copying the complete block. `php artisan threat-detection:doctor` reports options your published file is missing.

The published file is commented line by line. This page is the map: what each
block is for, and every environment variable.

## Environment variables

Every variable is optional.

| Variable | Default | Effect |
|---|---|---|
| `THREAT_DETECTION_ENABLED` | `true` | Master switch. |
| `THREAT_DETECTION_PARANOIA` | `4` | Run only rules graded at or below this paranoia level (1 precise to 4 noisy). `4` runs everything. See [Rules](rules.md). |
| `THREAT_DETECTION_ANOMALY_THRESHOLD` | `5` | The anomaly score at which a request counts as an attack. See [Rules](rules.md#scoring). |
| `THREAT_DETECTION_FIREWALL` | `monitor` | `off`, `monitor` or `enforce`. `monitor` never refuses anything. See [Enforcement](enforcement.md). |
| `THREAT_DETECTION_ENFORCE_PARANOIA` | `2` | The noisiest rule (1 to 4) allowed to count towards a block. Recording still uses every rule. |
| `THREAT_DETECTION_AUTH_PROTECTION` | `true` | Count failed logins and lock brute force and credential stuffing (enforce mode only). See [Limits](rate-limiting.md). |
| `THREAT_DETECTION_SCANNER_PROTECTION` | `true` | Ban addresses that walk the site: bursts of 404s or known-probe paths (enforce mode only). |
| `THREAT_DETECTION_BOT_VERIFICATION` | `true` | Verify a client that claims to be Googlebot, Bingbot and the like by reverse and forward DNS. |
| `THREAT_DETECTION_WHITELIST_MODE` | `skip` | `skip`: whitelisted addresses are not inspected. `inspect`: inspected and recorded, never blocked. |
| `THREAT_DETECTION_BYPASS_IPS` | *(empty)* | Comma-separated addresses or CIDR ranges the firewall skips entirely, even in `inspect` mode. |
| `THREAT_DETECTION_BANS` | `true` | Ban addresses that keep being refused (enforce mode only). |
| `THREAT_DETECTION_MODE` | `balanced` | `strict`, `balanced` or `relaxed`. See [Detection modes](detection.md#detection-modes). |
| `THREAT_DETECTION_MIN_CONFIDENCE` | `0` | Drop detections scoring below this (0–100). The mode's own floor still applies; the higher of the two wins. What the firewall refuses, or would refuse, is always recorded. |
| `THREAT_DETECTION_MAX_DETECTIONS` | `0` | Stop after this many matches in one request. `0` is unlimited. |
| `THREAT_DETECTION_TABLE` | `threat_logs` | Table that holds detections. |
| `THREAT_DETECTION_HOME_COUNTRY` | *(unset)* | ISO 3166-1 alpha-2 code, e.g. `US`. Used by geo-enrichment to set `is_foreign`. Unset, nothing is flagged foreign. |
| `THREAT_DETECTION_WHITELISTED_IPS` | *(empty)* | Comma-separated addresses or CIDR ranges that are never scanned. |
| `THREAT_DETECTION_BLOCKLISTED_IPS` | *(empty)* | Comma-separated denylist read by `ThreatDetection::isBlocklisted()`. Only `FirewallMiddleware` in `enforce` mode refuses these addresses. |
| `THREAT_DETECTION_SCAN_WINDOW_BYTES` | `8000` | Size of one scan window. |
| `THREAT_DETECTION_SCAN_WINDOW_OVERLAP` | `512` | Bytes shared by neighbouring windows. |
| `THREAT_DETECTION_SCAN_MAX_WINDOWS` | `8` | Windows read per segment (about 60 KB with the defaults). |
| `THREAT_DETECTION_SCAN_FLAG_OVERSIZED` | `true` | Report a segment longer than the budget as `Oversized Request Segment`. |
| `THREAT_DETECTION_SCAN_OVERSIZED_LEVEL` | `medium` | Severity of that report: `low`, `medium` or `high`. |
| `THREAT_DETECTION_PROBE_TRACKING` | `true` | Log requests for known-vulnerable paths such as `/.env`. |
| `THREAT_DETECTION_AI_PROBES` | `false` | Add the [AI-infrastructure probe pack](ai-threats.md#ai-infrastructure-probes). |
| `THREAT_DETECTION_PII_INDIA` | `false` | Turn on the [Indian personal-data pack](detection.md#regional-pii-packs). |
| `THREAT_DETECTION_DDOS_THRESHOLD` | `300` | Requests per window that count as a flood. |
| `THREAT_DETECTION_DDOS_WINDOW` | `60` | Window length in seconds. |
| `THREAT_DETECTION_CLOUDFLARE` | `false` | Turn on only if the site is behind Cloudflare: believe `CF-Connecting-IP` when the connection comes from a Cloudflare range. See [Behind Cloudflare](operations.md#behind-cloudflare-and-apache). |
| `THREAT_DETECTION_CLOUDFLARE_SECRET` | *(empty)* | A long random value that a Transform Rule in your zone sends in `X-Origin-Verify`. With it set, `CF-Connecting-IP` is believed only on requests that carry it. See [Behind Cloudflare, on Apache](cloudflare-apache.md#prove-a-request-came-through-your-zone). |
| `THREAT_DETECTION_COUNTER_DRIVER` | `auto` | Where counts live: `auto`, `cache`, `apcu` or `none`. See [Counters](operations.md#counters-and-the-flood-check). |
| `THREAT_DETECTION_UPLOADS` | `true` | Inspect uploaded files for executable extensions, PHP code and scripted SVGs. See [What is scanned](detection.md#what-is-scanned). |
| `THREAT_DETECTION_REDACT` | `true` | Mask credentials and listed values before a payload is stored. See [Privacy](privacy-and-redaction.md). |
| `THREAT_DETECTION_DASHBOARD` | `false` | Serve the dashboard. |
| `THREAT_DETECTION_DASHBOARD_PATH` | `threat-detection` | URL path of the dashboard. |
| `THREAT_DETECTION_API` | `false` | Serve the REST API for external clients. |
| `THREAT_DETECTION_API_PREFIX` | `api/threat-detection` | URL prefix of the REST API. |
| `THREAT_DETECTION_API_THROTTLE` | `60,1` | Laravel throttle string for the REST API. |
| `THREAT_DETECTION_NOTIFICATIONS` | `false` | Send Slack alerts. |
| `THREAT_DETECTION_SLACK_WEBHOOK` | *(empty)* | Incoming-webhook URL. |
| `THREAT_DETECTION_SLACK_CHANNEL` | `#threat-alerts` | Channel shown on the alert. |
| `THREAT_DETECTION_SLACK_USERNAME` | `ThreatBot` | Sender name shown on the alert. |
| `THREAT_DETECTION_STATS` | `true` | Count traffic for the dashboard's charts and the metrics endpoint. See [Monitoring](monitoring.md#traffic-statistics). |
| `THREAT_DETECTION_ALERT_WEBHOOK` | *(empty)* | URL that receives signed JSON alerts. See [Monitoring](monitoring.md#the-webhook). |
| `THREAT_DETECTION_ALERT_WEBHOOK_SECRET` | *(empty)* | Secret that signs those alerts. Without it they are unsigned. |
| `THREAT_DETECTION_ALERT_MAIL` | *(empty)* | Comma-separated addresses for high-severity alerts by mail. |
| `THREAT_DETECTION_DIGEST` | `false` | Send the scheduled summary. See [Monitoring](monitoring.md#the-digest). |
| `THREAT_DETECTION_CLOUDFLARE_SYNC` | `false` | Copy long bans to a Cloudflare IP List every five minutes. See [Monitoring](monitoring.md#cloudflare). |
| `THREAT_DETECTION_CLOUDFLARE_TOKEN` | *(empty)* | API token with "Account Filter Lists: Edit" only. |
| `THREAT_DETECTION_CLOUDFLARE_ACCOUNT` | *(empty)* | Account id (32 hexadecimal characters). |
| `THREAT_DETECTION_CLOUDFLARE_LIST` | *(empty)* | IP List id (32 hexadecimal characters). |
| `THREAT_DETECTION_METRICS` | `false` | Serve the Prometheus endpoint. See [Monitoring](monitoring.md#metrics). |
| `THREAT_DETECTION_METRICS_TOKEN` | *(empty)* | Bearer token the endpoint requires. With none, it answers nobody. |
| `THREAT_DETECTION_QUEUE` | `false` | Write detections from a queued job instead of the request. |
| `THREAT_DETECTION_DEFER_WRITES` | `true` | Without the queue, write the detection after the response is sent. See [Queueing](operations.md#queueing). |
| `THREAT_DETECTION_QUEUE_CONNECTION` | *(app default)* | Queue connection for that job. |
| `THREAT_DETECTION_QUEUE_NAME` | `default` | Queue name for that job. |
| `THREAT_DETECTION_RETENTION` | `true` | Purge old rows nightly at 02:00. Needs the Laravel scheduler. |
| `THREAT_DETECTION_RETENTION_DAYS` | `90` | Age at which a row is purged. A whole number, 1 or more; anything else schedules no purge and `doctor` says so. |
| `THREAT_DETECTION_GEO_ENDPOINT` | `https://ip-api.com/json` | Provider for `threat-detection:enrich`. See [Operations](operations.md#geo-enrichment). |
| `THREAT_DETECTION_ACTOR_SIGNALS` | `false` | Record [attempt-level evidence](ai-threats.md#actor-signals). |
| `THREAT_DETECTION_ACTOR_SIGNALS_TABLE` | `threat_actor_signals` | Table for that evidence. |
| `THREAT_DETECTION_ACTOR_SCORE` | `false` | Compute the [actor risk score](ai-threats.md#actor-risk-score). |
| `THREAT_DETECTION_LLM_INJECTION` | `false` | Report [prompt-injection-shaped content](ai-threats.md#llm-safe-threat-log). |
| `THREAT_DETECTION_SPOTLIGHT_EXPORTS` | `false` | Mark attacker-controlled cells in the CSV export. |

## Config blocks

### What is scanned

| Key | Purpose |
|---|---|
| `enabled`, `enabled_environments` | Master switch, and the environments where detection runs (`production`, `staging`, `local` by default; `null` or `[]` means all). |
| `only_paths` | If not empty, scan *only* these paths. Wildcards use `fnmatch`. |
| `skip_paths` | Never scan these paths (assets, health checks, Telescope and similar). Applied after `only_paths`. A banned or blocklisted address is still refused on them. |
| `scan` | Window size, overlap and budget (see [Security model](security-model.md#how-much-of-a-request-is-read)); `cookies.enabled` and `cookies.skip`; `allowed_hosts`. |
| `uploads` | `enabled` and `scan_bytes`: the checks on uploaded files. |
| `whitelisted_ips` | Addresses never scanned. Behind a proxy, see [TrustProxies](operations.md#before-you-enforce-on-an-ip-address). |
| `blocklisted_ips` | A static denylist for `ThreatDetection::isBlocklisted()`. Enforced only by `FirewallMiddleware` in `enforce` mode; see [Enforcement](enforcement.md) and [Acting on the data](operations.md#acting-on-the-data). |

### How it is judged

| Key | Purpose |
|---|---|
| `detection_mode` | Strictness. |
| `min_confidence` | Extra confidence floor. |
| `context_weights` | How much more suspicious a match is in the path, query or headers than in the body. |
| `threat_levels` | Keywords in a pattern's label that decide its severity (`high`, `medium`, `low`). A label that matches none is `low`. |
| `api_route_filtering` | Drops the listed severities on paths containing `/api/`. The default drops `low` **and `medium`**, except the labels in `never_suppress` (`SSRF`, `Directory Traversal`, `LFI`), which an API is most exposed to. Open redirect is still medium and still dropped; on an API-first app set `suppress_levels` to `['low']`. |
| `max_detections_per_request` | Early exit for a request that is obviously hostile. |

### Tuning false positives

`safe_fields`, `safe_paths`, `content_paths`, `auth_paths` and
`pattern_validators` are covered in [Tuning](tuning.md).

### What is detected

| Key | Purpose |
|---|---|
| `custom_patterns` | The extra rules the package ships (credentials, sensitive files, template injection, NoSQL, scanners and more) **and** the place for your own. `regex => label`, or `regex => ['label', 'level', 'contexts', 'validator']`. Replacing this key replaces the shipped list, so copy it first. |
| `probe_tracking` | Reconnaissance paths: `enabled`, `default_level`, `paths`, and the opt-in `ai_infrastructure` pack. |
| `regional_packs` | Opt-in personal-data patterns. Only `india` today. |
| `ddos` | Flood threshold and window. |
| `limits` | `policies` (named rate limits), `auth` (login brute force and stuffing), `scanners` (404 and probe bursts), `bots` (crawler verification) and `response` (the 429). See [Limits](rate-limiting.md). |
| `firewall` | `mode`, `paranoia_level`, `enforce_paths`, `monitor_paths`, `whitelist`, `bypass_ips`, `response` (`status`, `view`, `message`) and `bans`. See [Enforcement](enforcement.md). |
| `rules` | `paranoia_level`, `disabled` (ids or names), `paths` (directories of your own rule files), and `cache` / `cache_path` (the built rule set kept as a PHP file for OPcache; on by default, never needs clearing). See [Rules](rules.md). |
| `scoring` | `weights` per severity and the `threshold`. See [Rules](rules.md#scoring). |
| `counters` | `driver`: the backend for flood counts. |
| `proxy` | `cloudflare.enabled` and `cloudflare.ranges`: how the real client address is read behind Cloudflare. |
| `llm_log_safety` | Opt-in prompt-injection patterns and export spotlighting. |

### What happens to a detection

| Key | Purpose |
|---|---|
| `redact` | `enabled`, `mask`, `fields` and `labels`. See [Privacy](privacy-and-redaction.md). |
| `notifications` | Slack: `enabled`, `slack_webhook`, `slack_channel`, `slack_username`, `notify_levels` (`['high']` by default), `max_per_minute` (`20`; `0` for no cap). |
| `stats` | `enabled` and `retention_days` (30). See [Monitoring](monitoring.md#traffic-statistics). |
| `alerts` | `on` (kinds sent), `throttle` (`limit`, `window`), a block each for `slack`, `webhook` and `mail`, and `digest` (`enabled`, `minutes`). See [Monitoring](monitoring.md#alerts). |
| `edge` | `cloudflare`: `sync`, `token`, `account_id`, `list_id`, `min_ban_minutes` (60), `max_items` (5000). See [Monitoring](monitoring.md#cloudflare). |
| `metrics` | `enabled`, `token`, `path`, `allowed_ips`. See [Monitoring](monitoring.md#metrics). |
| `table_name` | Table that holds detections (`THREAT_DETECTION_TABLE`). |
| `home_country` | Country code used by geo-enrichment to set `is_foreign`. |
| `queue` | Offload the write. |
| `retention` | Nightly purge. |
| `actor_signals`, `actor_score` | Opt-in actor analysis. See [AI threats](ai-threats.md). |
| `enrichment` | Geo-lookup endpoint. |

### Who can see it

| Key | Purpose |
|---|---|
| `dashboard` | `enabled`, `path`, `middleware` (`['web']`) and `security_headers`. |
| `api` | `enabled`, `prefix`, `middleware` (`['api']`), `throttle`. |

Access is decided by two Gates, not by config. See
[Dashboard and API](dashboard-and-api.md#who-can-open-it).
