# Upgrading

This package is a maintained fork of
[`jayanta/laravel-threat-detection`](https://github.com/jay123anta/laravel-threat-detection),
and the first upgrade path documented here is **from that package (1.9.x) to this
one**. Later versions of this package list what they need below.

## The package has a new name

`dhanush167/laravel-threat-detection` is now `dhanush167/laravel-rampart`. Swap one for the
other in Composer; nothing else in your application changes. The commands, the config file, the
environment variables, the tables and the PHP namespace keep the names they had.

Back up `composer.json`, `composer.lock` and `vendor` first, and try it on a staging copy. On a
live site, run `php artisan down` before and `php artisan up` after.

Point Composer at the renamed repository. `threat-detection` is the name the old one was given when
it was added; look under `repositories` in `composer.json` if yours is called something else:

```bash
composer config --unset repositories.threat-detection
composer config repositories.rampart vcs https://github.com/dhanush167/laravel-rampart
```

Then swap the two in one step:

```bash
composer remove dhanush167/laravel-threat-detection --no-update
composer require dhanush167/laravel-rampart:dev-main
```

Keep `--no-update`. It leaves the old package in place until the new one is ready; without it the
application is left with neither, and fails on every request while `bootstrap/app.php` names the
middleware. `:dev-main` is needed until a release is tagged.

Finish with the commands under [Updating](README.md#updating), after `composer update`.

## From 1.x to 2.0

2.0 turns the package from an intrusion detection system into one that can also be a
firewall. **Nothing is refused unless you switch enforcement on**: installed as before,
with `ThreatDetectionMiddleware`, it still only records. What changes for everyone is
that it records more (more of each request is read, and some rules that could never
fire now do), and that it needs PHP 8.4.

The short version, for a typical upgrade, once you have
[swapped the package name](#the-package-has-a-new-name):

```bash
composer require dhanush167/laravel-rampart:dev-main
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
php artisan threat-detection:doctor
```

Then expect more rows for a week and tune with [Tuning](docs/tuning.md). The steps in
detail, in the order the changes were made:

1. **PHP 8.4 or newer.** Composer refuses to install on anything older.
2. **Publish and run the new migration** (indexes on `threat_logs`):

   ```bash
   php artisan vendor:publish --tag=threat-detection-migrations
   php artisan migrate
   ```

   Migrations already published are skipped, so only the new one is added. On a
   very large table, run it in a quiet period.
3. **Behind Cloudflare? Set `THREAT_DETECTION_CLOUDFLARE=true`.** `CF-Connecting-IP` is
   not used otherwise, and every visitor then looks like a Cloudflare address, on which
   bans and login locks do not act. Set `THREAT_DETECTION_CLOUDFLARE_SECRET` too
   ([why, and how](docs/cloudflare-apache.md#prove-a-request-came-through-your-zone)), and
   run `php artisan threat-detection:doctor` to confirm. Not behind Cloudflare? Check that
   a published config does not still say `true`.
4. **Flood detection may turn on** if APCu is installed and your cache is `file`
   or `database`. Set `THREAT_DETECTION_COUNTER_DRIVER=none` to keep it off.
5. **Your own tests**, if they seed the flood counter or call the middleware
   directly: see "Upgrade notes" in the [changelog](CHANGELOG.md).
6. **Expect new rows for a week**, and tune with [Tuning](docs/tuning.md). Cookies,
   the Referer, XML and text bodies, uploads, and SSRF/traversal on `/api/`
   routes are now scanned. If your application accepts source-code uploads, set
   `THREAT_DETECTION_UPLOADS=false`, or exclude the finding for that route.
7. **Run the two new migrations** (the same `vendor:publish` then `migrate` as
   step 2). They add `rule_ids`, `anomaly_score` and `request_id` to the log table,
   and let exclusions name a rule, a route and an expiry. The package keeps working
   without them, and `threat-detection:doctor` says what is missing. Run them in a
   quiet period on a very large table.
8. **Enforcement is opt-in and off.** Nothing above makes the package refuse a request.
   To turn it on, follow [Enforcement](docs/enforcement.md): register
   `FirewallMiddleware` in place of `ThreatDetectionMiddleware`, run the new
   `create_threat_bans_table` migration, and stay in `monitor` mode until
   `php artisan threat-detection:ready` says yes.
9. **Login protection watches `login` by default.** If your login URL is something else
   (`api/login`, `auth/signin`), set `limits.auth.paths`; `threat-detection:doctor` warns when
   no `POST` route matches. It only acts in `enforce` mode. See [Limits and abuse](docs/rate-limiting.md).
10. **Published config?** Add `limits`, `firewall`, `rules`, `scoring`, `api_route_filtering.never_suppress`, `scan.cookies`,
   `scan.allowed_hosts` and `uploads` from the shipped file (`threat-detection:doctor`
   lists what is missing). Without them the code defaults apply, which are the same.
11. **Run the statistics migration and keep the scheduler running.** `create_threat_stats_minute_table` (the same
    `vendor:publish` then `migrate`) backs the dashboard's charts; the rollup that fills it is a scheduled task.
    Add `stats`, `alerts`, `edge` and `metrics` to a published config. Alerts, the Cloudflare sync and the metrics
    endpoint are off or have nowhere to send until you configure them. See [Monitoring](docs/monitoring.md).
12. **Expect a few more detections again.** Text that carries a rule's own keyword but no
    quote, bracket or angle bracket (`allow_url_include=1`, `api_key=...`, `nc -lvp 4444`)
    used to be skipped before any rule saw it, and a double quote inside a value arrived
    escaped, so a serialised PHP object could not match. Both are fixed; the attack corpus
    (`tests/Corpus`) found them.
13. **A credential in a request no longer refuses it on its own.** `Password Exposure`,
    `API Key Exposure`, `Access Token Leak` and the other `token` rules are still recorded
    and scored, but count towards a refusal only alongside an attack, as scanner
    User-Agents already did. An API that takes `?access_token=` is no longer refused in
    enforce mode.
14. **The storage directory must be writable by the web server**, as Laravel already
    requires: the built rule set is kept in `storage/framework/cache` so it is not rebuilt
    on every request (`rules.cache`). If it cannot be written, the rules are built per
    request, as before, and the log says so.
15. **Bans, login locks and rate limits now work on the `database` and `file` caches.** On a
    site that already enforces, they begin to act. Check the `would_block` rows first, or
    set `THREAT_DETECTION_COUNTER_DRIVER=none` to keep them off.
16. **Published config? Take `livewire/*` out of `skip_paths`.** It is no longer in the
    shipped list, but yours still has it, and nothing sent to a Livewire or Filament page is
    scanned while it does. Stay in `monitor` mode for a week after removing it.
17. **Warnings about a lasting problem** (no counter backend, an unreadable ban list) are
    written once an hour, not once per request.
18. **Rows now say who was signed in**, also when `FirewallMiddleware` is global. It used to
    leave `user_id` empty, because it runs before the session starts. If your users are keyed by
    UUID or ULID, the column has to be able to hold that ([Database](#6-database), below).
19. **Published config? Replace the `Web Shell Signature` line in `custom_patterns`** with the one in
    the shipped file. The old pattern (`/c99|r57|b374k|wso|c100/i`) matches random ids, and in
    enforce mode refuses the visitors who send them.


## From `jayanta/laravel-threat-detection` 1.9.x

Plan for about half an hour. Nothing in your `threat_logs` data is lost, but
three things need action: the package and namespace, access to the dashboard, and
the published config.

### 1. Requirements

Laravel **12 or 13** and PHP 8.2+ (Laravel 13 needs PHP 8.3). Laravel 10 and 11
are no longer supported and Composer will refuse to install the package on them.

### 2. Swap the package

```bash
composer config repositories.rampart vcs https://github.com/dhanush167/laravel-rampart
composer remove jayanta/laravel-threat-detection --no-update
composer require dhanush167/laravel-rampart:dev-main
```

The PHP namespace changed from `JayAnta\ThreatDetection` to
`Dhanush167\ThreatDetection`. Search your own code for the old one (a listener
for `ThreatDetected`, the middleware in `bootstrap/app.php`, a use of the
facade, a custom pattern class) and replace it:

```bash
grep -rn "JayAnta\\\\ThreatDetection" app bootstrap config routes
```

Class names, artisan commands, table names, the `threat-detect` middleware
alias, the `ThreatDetection` facade alias and every `THREAT_DETECTION_*`
variable that still exists are unchanged.

### 3. Define who may open the dashboard and API

The `guard` settings are gone. Access is decided by two
[Gates](docs/dashboard-and-api.md#who-can-open-it) you define in your
application; until you do, they allow the `local` environment only, so a
production install goes from "any logged-in user" to "nobody", not the other
way round.

```php
Gate::define('viewThreatDetection', fn (?User $user) => $user?->is_admin === true);
Gate::define('manageThreatDetection', fn (?User $user) => $user?->is_admin === true);
```

| Before | Now |
|---|---|
| `THREAT_DETECTION_DASHBOARD_GUARD=auth` | Keep `auth` in `dashboard.middleware` (see step 4), and define the gates |
| `…_GUARD=role` + `…_ROLE=admin` | `Gate::define(…, fn ($user) => $user?->hasRole('admin'))` |
| `…_GUARD=ip` + `…_IPS=…` | Check `request()->ip()` inside the gate, or restrict at your web server |
| `THREAT_DETECTION_API_GUARD`, `_API_ROLE`, `_API_IPS` | The same two gates, plus `api.middleware` |
| `THREAT_DETECTION_API_WRITE_GUARD` | `manageThreatDetection` |
| The `threat-dashboard-auth` middleware alias | `threat-detection.authorize:view` or `:manage` |

Delete the removed variables from `.env`; they are ignored. `php artisan threat-detection:doctor`
reports gates you have not defined.

### 4. Check what changed defaults

| Setting | Upstream | Now | Do this if you relied on the old value |
|---|---|---|---|
| REST API | on | **off** | `THREAT_DETECTION_API=true` |
| `api.middleware` | `['api', 'auth:sanctum']` | `['api']` | Put your authenticating middleware back, for example `['api', 'auth:sanctum']`; without one the gate sees a guest |
| `dashboard.middleware` | `['web', 'auth']` | `['web']` | Add `auth` if you want guests redirected to your login page instead of receiving a 403 |
| Retention | off | **on**, 90 days | `THREAT_DETECTION_RETENTION=false` to keep everything. Needs the scheduler. |
| `THREAT_DETECTION_HOME_COUNTRY` | `IN` | *(unset)* | Set your country code, or `is_foreign` is never set |
| Indian PII patterns (Aadhaar, PAN, mobile, bank account, IFSC) | always on | **opt-in** | `THREAT_DETECTION_PII_INDIA=true` |
| Dashboard and API access | by `guard`, default none | by gates, default local-only | See step 3 |

### 5. Re-publish the config and compare

Your published `config/threat-detection.php` predates this version, and Laravel
merges package config one level deep, so a published file defines each top-level
key wholesale. Take a copy, re-publish, and carry your changes across:

```bash
cp config/threat-detection.php /tmp/threat-detection.old.php
php artisan vendor:publish --tag=threat-detection-config --force
php artisan threat-detection:doctor
```

The doctor lists options your file is missing or defines that no longer exist.
Removed: `dashboard.guard`, `.role`, `.allowed_ips`, `api.guard`, `.write_guard`,
`.role`, `.allowed_ips`, and the whole `ai_guard` block. New: `scan`,
`regional_packs`, and the `dashboard.security_headers` and `api.middleware`
defaults described in [Configuration](docs/configuration.md).

### 6. Database

No migration is required if your tables work today. Two optional changes:

- **If your users are keyed by UUID or ULID**, the original `user_id` column
  (`unsignedBigInteger`) cannot hold them, and on strict MySQL or PostgreSQL every
  detection by a signed-in user in that request was being discarded. Change the
  columns to strings:

  ```php
  Schema::table('threat_logs', function (Blueprint $table) {
      $table->string('user_id', 64)->nullable()->change();
  });
  Schema::table('threat_exclusion_rules', function (Blueprint $table) {
      $table->string('created_by_user_id', 64)->nullable()->change();
  });
  ```

  New installs of this package already create them this way. Integer keys
  keep working either way.
- The separate `add_confidence_to_threat_logs_table` migration is folded into the
  create migration. If you already ran it, leave it where it is.

### 7. Register the middleware globally

Upstream's instructions put the middleware in the `web` group. That only runs
once a route has matched, so probes for paths you do not serve (`/.env`,
`/wp-admin`) were never recorded. Move it:

```php
// bootstrap/app.php
$middleware->append(\Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware::class);
```

and remove it from the `web` and `api` groups. The cost: global middleware runs
before the session starts, so rows carry no `user_id`. Keep the `web`-group
registration if you need that more than the probes, or use `FirewallMiddleware`,
which fills it in after the response. `threat-detection:doctor` says which you have.

### 8. Removed features

- **The `laravel-ai-guard` integration** (its events, the identity terms in the
  actor score, `THREAT_DETECTION_AI_GUARD`, the dashboard badges) is gone. The
  actor score still works; it just has six terms instead of eight.
- **Slack alerts** are always a webhook POST. If you listened for
  `ThreatAlertSlack::toSlack()`, use `ThreatAlertSlack::send()` or the
  `ThreatDetected` event.

### 9. Check it

```bash
php artisan migrate
php artisan threat-detection:doctor
php artisan route:clear
```

Then open the dashboard as someone your gate allows, and send yourself a test
request ([README](README.md#try-it)).

## Reporting problems

If anything here is wrong or missing, please open an issue. If it is a security
problem, use [SECURITY.md](SECURITY.md) instead.
