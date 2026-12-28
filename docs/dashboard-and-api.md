# Dashboard and API

The dashboard and the REST API show attacker addresses, URLs and fragments of
request bodies. Both are **off by default**, and both are **closed by default**
when you turn them on: until you say who may open them, only the `local`
environment can.

## Who can open it

Access is decided by two [Gates](https://laravel.com/docs/authorization#gates)
that you define in your application:

| Gate | Allows |
|---|---|
| `viewThreatDetection` | The dashboard and every read endpoint. |
| `manageThreatDetection` | Marking a threat a false positive and deleting an exclusion rule. Either one switches a detection off for everyone, which is a different privilege from reading the log. |

Define them in a service provider's `boot()`:

```php
use App\Models\User;
use Illuminate\Support\Facades\Gate;

Gate::define('viewThreatDetection', fn (?User $user) => $user?->is_admin === true);
Gate::define('manageThreatDetection', fn (?User $user) => $user?->is_admin === true);
```

The callback receives the authenticated user, or `null` for a guest. Any
authorisation approach you already use works inside it (a role package, a
policy, an allowlist of emails).

Until you define them, both gates allow the `local` environment and nothing
else, so an install that never defines them denies everyone in production. The
check is also **fail-closed**: an unknown ability name, a gate that throws, or a
failed user lookup is a refusal.

`php artisan threat-detection:doctor` reports a gate you have not defined, and
an API with nothing in its middleware that identifies the caller.

## The dashboard

```env
THREAT_DETECTION_DASHBOARD=true
```

Open `/threat-detection` (change it with `THREAT_DETECTION_DASHBOARD_PATH`).

It is served in the `web` group, so the session cookie that opened the page also
authenticates the page's own requests. Add `auth` to `dashboard.middleware` if
you want guests sent to your login page instead of receiving a 403:

```php
'dashboard' => ['middleware' => ['web', 'auth']],
```

The page is built from Blade, Alpine.js and Chart.js. All scripts are served by
the package itself (see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)); it
loads nothing from a CDN, and its Content-Security-Policy names no external
host. Along with it the package sends `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`
(`dashboard.security_headers`; turn it off only if you have published and
changed the view).

Web attacks and AI-related threats are shown in separate sections, because they
need different responses:

| Section | Shows |
|---|---|
| Health strip | Which optional detection features are on. A switched-off feature says *off*, never *0*. |
| **Web attacks** | Counts, a seven-day timeline and the detection log for classic attacks. |
| **AI-related threats** | Probes for exposed model infrastructure, and content written for an LLM to read. |
| Adaptive behaviour | Retry bursts, mutation chains and payload clusters. |
| Actors | The risk ranking, with every term behind each score. |
| Volume | Top addresses and countries. |

"AI-related" describes what was **targeted**, not who attacked; the dashboard
never labels anyone an AI attacker on behaviour alone. The last three sections
need the opt-in features in [AI threats](ai-threats.md).

To override the view: `php artisan vendor:publish --tag=threat-detection-views`.

## The REST API

For scripts, a SIEM or your own front end. The dashboard does not use it, so
leave it off unless something outside the dashboard needs the data.

```env
THREAT_DETECTION_API=true
```

The routes are mounted under `api/threat-detection` in Laravel's `api` group,
checked against the same two gates. The `api` group has **no session**, so a
gate that asks "who is this?" sees a guest unless something authenticates the
request first. Add that to the middleware:

```php
'api' => [
    'enabled'    => true,
    'middleware' => ['api', 'auth:sanctum'],
    'throttle'   => '60,1',
],
```

(Sanctum is only an example; any guard works. `composer require laravel/sanctum`
if you want it.)

### Writes and CSRF

When a write request is authenticated by **session cookie**, it must also carry
a CSRF token, or it is refused with **419**. Any of these is accepted: a
`_token` field, an `X-CSRF-TOKEN` header, or an `X-XSRF-TOKEN` header carrying
Laravel's encrypted `XSRF-TOKEN` cookie, which axios sends on its own. Requests
with no session, such as bearer-token clients, are not asked for one: there is no
cookie for a third-party page to ride on.

### Endpoints

All paths are relative to the API prefix, or to `<dashboard path>/api` when the
dashboard calls them.

| Method | Path | Gate | Returns |
|---|---|---|---|
| GET | `/threats` | view | Paginated, filterable list. |
| GET | `/threats/{id}` | view | One row. |
| POST | `/threats/{id}/false-positive` | **manage** | Marks a false positive and creates an exclusion rule. |
| GET | `/stats` | view | Totals: high, medium, low, unique and foreign IPs, cloud attacks, today, last hour. |
| GET | `/summary` | view | Breakdown by type, level and address. |
| GET | `/live-count` | view | Detections in the last hour. |
| GET | `/by-country` | view | Grouped by country. |
| GET | `/by-cloud-provider` | view | Grouped by cloud provider. |
| GET | `/top-ips` | view | Most frequent addresses (`limit`, 1–100, default 20). |
| GET | `/timeline` | view | Counts per day and severity for charts (`days`, 1–365, default 7). |
| GET | `/ai-threats` | view | The dashboard's AI section (`days`, 1–365, default 7). |
| GET | `/ip-stats?ip=` | view | One address's history. |
| GET | `/correlation?type=` | view | `all`, `coordinated`, `campaigns`, `rapid`, `mutations`, `clusters`, `retries` or `actors`. |
| GET | `/export` | view | CSV, newest first, at most 10,000 rows; takes `keyword`. |
| GET | `/exclusion-rules` | view | The exclusion rules. |
| DELETE | `/exclusion-rules/{id}` | **manage** | Deletes one. |
| GET | `/firewall` | view | The mode in effect, active bans, the last hour's counts, the rules firing most, and which alert channels exist (names only). |
| GET | `/events` | view | Detections newer than `since_id`, oldest first (`limit`, 1–100, default 40). Answers `304` when nothing is newer. |
| GET | `/stats/traffic` | view | Per-minute traffic outcomes as a series (`hours`, 1–168, default 24; `step` in minutes). |
| POST | `/bans/lift` | **manage** | Lifts the bans on `address`. |
| POST | `/enforcement` | **manage** | `action` is `pause` (with `minutes`, 1–1440) or `resume`. |

`/threats`, `/stats`, `/timeline`, `/top-ips` and `/by-country` also accept
`category=ai` or `category=traditional`.

Filters on `/threats`:

| Parameter | Meaning |
|---|---|
| `keyword` | Search address, URL and type (up to 8,192 characters). |
| `ip`, `type`, `country`, `cloud_provider` | Filter by that column (`type` matches as a substring). |
| `level` | `high`, `medium` or `low`. |
| `is_foreign`, `is_false_positive` | `true` or `false`. |
| `date_from`, `date_to` | Inclusive range. A `date_to` without a time covers that whole day. |
| `category` | `ai` or `traditional`. |
| `per_page` | 1–100, default 20. |

Responses are JSON of the form `{"success": true, "data": …}`:

```json
{
  "success": true,
  "data": {
    "total_threats": 847,
    "high_severity": 23,
    "medium_severity": 156,
    "low_severity": 668,
    "unique_ips": 94,
    "foreign_ips": 67,
    "cloud_attacks": 12,
    "today": 34,
    "last_hour": 5
  }
}
```

### CSV export safety

Cells that begin with `=`, `+`, `-`, `@` or a control character are prefixed so a
spreadsheet does not evaluate them as formulas. With
`THREAT_DETECTION_SPOTLIGHT_EXPORTS=true` the `url` and `type` cells are also
wrapped as untrusted data for LLM triage; see
[AI threats](ai-threats.md#spotlighting-the-export).
