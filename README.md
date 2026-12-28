<p align="center">
  <a href="https://github.com/dhanush167/laravel-rampart/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/dhanush167/laravel-rampart/tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <img src="https://img.shields.io/badge/PHP-8.4%2B-777bb4?style=flat-square" alt="PHP 8.4+">
  <img src="https://img.shields.io/badge/Laravel-12%20%7C%2013-ff2d20?style=flat-square" alt="Laravel 12 | 13">
  <img src="https://img.shields.io/badge/PHPStan-level%208-brightgreen?style=flat-square" alt="PHPStan level 8">
  <img src="https://img.shields.io/badge/code%20style-Pint-orange?style=flat-square" alt="Code style: Pint">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT license"></a>
</p>

# Laravel Rampart

**Intrusion detection for Laravel, with enforcement you switch on.** It scans
every request for SQL injection, XSS, command injection, path traversal, SSRF,
scanners and reconnaissance probes, and records each hit in your database with the
context only your application has: the route, the decoded payload, the signed-in
user.

**Out of the box it never blocks, filters or modifies a request.** It is an IDS
until you choose otherwise: registered as shown below, it only records. Enforcement
is a separate, opt-in layer ([Enforcement](docs/enforcement.md)) that starts in
`monitor` mode and shows you what it *would* have refused before it refuses anyone.


<p align="center">
  <img src="art/dashboard.png" alt="The Threat Detection dashboard: web attacks, AI-related threats, adaptive behaviour, an actor ranking and volume, shown with demo data" width="100%">
</p>

## Why

Your access log shows a URL and a status code. It does not show the decoded
payload, which of your routes was targeted, or whether the same address has
tried forty other things this hour:

```
GET /wp-admin/setup-config.php          404   on a site that is not WordPress
GET /.env                               404   someone wants your database password
GET /?id=1' UNION SELECT password FROM  200   SQL injection against a real route
GET /phpmyadmin/index.php               404   scanning for an admin panel
```

This package answers those questions, and gives you the data to act on them:
fail2ban and nginx exports, a `ThreatDetected` event, helpers for your own
blocking middleware. Think security camera, not lock.

## What you get

- **About 150 attack patterns** across injection, XSS, traversal, SSRF,
  template and command injection, deserialization, known CVEs, web shells and
  credential leaks, plus scanner, bot and headless-browser signatures.
- **Opt-in enforcement.** A firewall middleware that starts in `monitor` mode and refuses
  nothing. After a week, `php artisan threat-detection:ready` shows who it would have refused,
  points out who of them may be a real visitor, and says whether it is safe to turn on. Then it
  refuses attacks and bans repeat offenders, with a pause switch and a policy of failing open.
  See [Enforcement](docs/enforcement.md).
- **Behaviour over time.** Sliding-window rate limits (IPv6 by /64, per user or per field),
  brute-force and credential-stuffing defence from Laravel's login events, scanner bans, and
  search-engine crawlers verified by reverse DNS so they are never banned for stale links.
  Bans, login protection and rate limits work on any cache, Laravel's default included.
  See [Limits and abuse](docs/rate-limiting.md).
- **Rules with identities, and a score.** Every pattern has a permanent id, a
  severity and a paranoia level; you can add your own, switch any off, exclude one
  for a route or for a week, and read each request's anomaly score. See
  [Rules](docs/rules.md).
- **Live monitoring and alerts.** Traffic charts and a live feed on the dashboard, alerts
  for bans and login attacks to Slack, a signed webhook or mail, long bans pushed to a
  Cloudflare IP List, and a Prometheus endpoint. See [Monitoring](docs/monitoring.md).
- **Tested against real requests.** Every rule has an attack in a request corpus that must
  trigger it, and a corpus of ordinary traffic must never be refused
  ([tests/Corpus](tests/Corpus/README.md)).
- **The whole request, not only the query.** Cookies, the Referer, every header
  value, XML and text bodies, parameter names and uploaded files (executable
  extensions, PHP code, scripted SVGs) are scanned, and so are Livewire and
  Filament requests. Padding a request does not move a payload out of reach.
- **Probe tracking** for `/.env`, `/wp-admin`, `/phpmyadmin`, `/actuator` and
  about fifty more paths, where the path itself is the evidence.
- **Evasion resistance.** Payloads are decoded repeatedly (entities, escapes,
  percent-encoding, SQL comments) until they stop changing, then matched.
  Padding a request does not hide a payload; see
  [the security model](docs/security-model.md#how-much-of-a-request-is-read).
- **Confidence scoring, three sensitivity modes, and precise false-positive
  controls**, so you can tune it to your application.
- **A dashboard** (Blade, Alpine.js and Chart.js, served by the package, no CDN)
  and a REST API, both closed until you define who may open them.
- **Credentials masked before storage**, in form fields and headers, and in XML,
  YAML or broken JSON bodies too. Retention is on by default, and there are no
  network calls you did not choose: each one is listed in
  [Privacy](docs/privacy-and-redaction.md#what-leaves-your-server).
- **Exports and hooks:** fail2ban, nginx and Apache deny lists, CSV, Slack
  alerts, events, a queue option, and geo-enrichment.
- **Opt-in AI-related detection:** probes for exposed LLM infrastructure,
  prompt injection aimed at whoever reads your log, and an actor risk score. See
  [AI threats](docs/ai-threats.md).

## Requirements

- PHP 8.4 or newer
- Laravel 12 or 13
- Any database Laravel supports; MySQL, PostgreSQL and SQLite are tested
- Any cache driver. No Redis and no queue worker is required. Redis, Memcached or
  APCu is needed for what counts every request: the flood check and the traffic charts.
- The Laravel scheduler running every minute, for statistics, retention and alerts

## Installation

The short version. The [installation guide](docs/installation.md) has every step in full, other
ways to install, how to turn enforcement on, and troubleshooting.

**1. Install the package.** It is installed from its GitHub repository:

```bash
composer config repositories.rampart vcs https://github.com/dhanush167/laravel-rampart
composer require dhanush167/laravel-rampart:dev-main
```

`:dev-main` is needed because no release is tagged yet: without it Composer finds no stable
version and stops. Run Composer with PHP 8.4 or newer: `php -v` shows which one it will use.

Is `dhanush167/laravel-threat-detection` installed already? That is this package under its old
name. [Swap it](UPGRADING.md#the-package-has-a-new-name) instead.

**2. Publish the migrations and run them.** This step is required: without it
the detections have nowhere to go, and the only trace is an error in
`storage/logs/laravel.log`.

```bash
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
```

**3. Register the middleware globally** in `bootstrap/app.php`:

```php
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;

->withMiddleware(function (Middleware $middleware) {
    $middleware->append(ThreatDetectionMiddleware::class);
})
```

To be able to refuse attacks as well, register `FirewallMiddleware` instead (not as well). It
starts in `monitor` mode and refuses nothing until you turn it on; see
[Enforcement](docs/enforcement.md).

Global is deliberate. Group middleware (`web`, `api`) only runs once the router
has matched a route, so a request for `/.env` or `/wp-admin`, which is a 404 on
your application, never reaches it and the probes you most want to see go
unrecorded. The trade-off is that global middleware runs before the session
starts. `FirewallMiddleware` fills in who was signed in after the response, and
`ThreatDetectionMiddleware` cannot, so its rows carry no user. If you use that one and
would rather have the user, add it to the `web` group instead and accept that probes for
paths you do not serve are missed (or serve them with a fallback route that carries it).

**4. Run the scheduler.** Statistics, retention and alerts are scheduled tasks. Add the
standard Laravel line to the crontab, using the same PHP 8.4:

```cron
* * * * * cd /path/to/your-app && php artisan schedule:run >> /dev/null 2>&1
```

**5. Behind Cloudflare? Say so.** Skip this if you are not. Without it every visitor looks like a
Cloudflare address, and bans and login locks do not act on them:

```env
THREAT_DETECTION_CLOUDFLARE=true
```

Set `THREAT_DETECTION_CLOUDFLARE_SECRET` as well, so that nobody else's Cloudflare account can send
you a false visitor address. [Behind Cloudflare, on Apache](docs/cloudflare-apache.md) shows how.
Behind another proxy or a load balancer, configure Laravel's `TrustProxies` instead.

**6. Check it.**

```bash
php artisan threat-detection:doctor
```

The doctor looks for the failures that look exactly like "no attacks": a table
missing a column, middleware that is not applied, a dashboard nobody can open.
It prints the fix for each and exits non-zero on a real failure, so it is safe
in CI or a deploy step.

Optionally publish the config (`--tag=threat-detection-config`). It works with
the defaults; see [Configuration](docs/configuration.md).

### Try it

```bash
php artisan serve
curl "http://localhost:8000/?q=%27%20UNION%20SELECT%20password%20FROM%20users--"
curl "http://localhost:8000/.env"
php artisan threat-detection:stats
```

You should see four rows: the injection (high), the probe for `/.env` (medium),
and two low-severity ones, for the `SELECT` in the query and for `curl`'s user
agent. A few things to know when testing:

- The same address (for IPv6, the same /64) and attack type is written **once
  per five minutes** (deduplication), so use a different attack for each try, or wait. The stats
  count rows, not attempts.
- Detection is skipped for whitelisted addresses and outside
  `enabled_environments` (`production`, `staging` and `local` by default).

## Updating

If `composer.json` still says `dhanush167/laravel-threat-detection`,
[swap the name](UPGRADING.md#the-package-has-a-new-name) first.

```bash
composer update dhanush167/laravel-rampart
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
php artisan config:clear
php artisan queue:restart
php artisan threat-detection:doctor
```

Then reload PHP-FPM or Apache, so OPcache drops the old code. If you update a clone with `git pull`
instead of Composer, run `composer dump-autoload -o` in your application afterwards, or new classes
may not be found.

Check these before you update a live site:

- **Behind Cloudflare:** set `THREAT_DETECTION_CLOUDFLARE=true` first. It is off by default now.
- **You published the config:** your copy keeps the old values. Take `livewire/*` out of
  `skip_paths`, or nothing sent to a Livewire or Filament page is scanned.
- **You enforce without Redis, Memcached or APCu:** bans, login locks and rate limits now work on
  the `database` and `file` caches, so they begin to act. Run
  `php artisan threat-detection:enforcement pause` first, and `resume` when
  `php artisan threat-detection:ready` says yes.

[UPGRADING.md](UPGRADING.md#from-1x-to-20) has the full list.

## The dashboard

```env
THREAT_DETECTION_DASHBOARD=true
```

Open `/threat-detection`. It is **closed by default**: until you define the two
gates below, only the `local` environment can open it, so in production nobody
can, rather than everybody.

```php
// app/Providers/AppServiceProvider.php, in boot()
use App\Models\User;
use Illuminate\Support\Facades\Gate;

Gate::define('viewThreatDetection', fn (?User $user) => $user?->is_admin === true);
Gate::define('manageThreatDetection', fn (?User $user) => $user?->is_admin === true);
```

`view` opens the dashboard and every read endpoint. `manage` is needed to mark a
false positive or delete an exclusion rule, because either one switches a
detection off for everyone. Details, the optional REST API and its endpoints:
[Dashboard and API](docs/dashboard-and-api.md).

## Expect noise on day one

An untuned install flags legitimate content: a search for `UNION SELECT`, a blog
post containing `<script>`, a support ticket with a pasted SQL error. They are,
byte for byte, what an attacker would send, and only your application knows
which fields are allowed to carry them. The measured list is in
[Tuning](docs/tuning.md#what-an-untuned-install-logs), along with the controls
that silence them precisely (`safe_paths`, `safe_fields`, `content_paths`,
exclusion rules). Tune before you judge the output.

## What it will not do

- **Block anything, unless you turn that on.** The default middleware only records.
  [Enforcement](docs/enforcement.md) is opt-in, defaults to `monitor`, and is built
  to complement Cloudflare or your web server's rules, not to replace them.
- **Catch everything.** It matches attacks that look like known attacks.
  Silence means "nothing matched", never "nothing happened".
- **Read unlimited input.** Each request segment is read up to about 60 KB. A form
  or JSON body larger than that is reduced to the fields that could hold an
  attack; anything beyond is reported as `Oversized Request Segment`. Set a
  request-size limit at your web server as well.
- **Replace secure code.** Parameterised queries, validation and output
  escaping are your defences. This gives you visibility.

## Documentation

| | |
|---|---|
| [Installation guide](docs/installation.md) | Every step from `composer require` to a checked install, updating, removing, troubleshooting |
| [Configuration](docs/configuration.md) | Every option and environment variable |
| [Limits and abuse](docs/rate-limiting.md) | Rate limits, login brute force and credential stuffing, scanners, crawler verification |
| [Enforcement](docs/enforcement.md) | Monitor and enforce modes, block pages, bans, the emergency stop, failure policy |
| [Rules and scoring](docs/rules.md) | Rule ids, your own rules, paranoia levels, the anomaly score, exclusions by rule |
| [How detection works](docs/detection.md) | The pipeline, categories, scoring, modes, probes, custom patterns |
| [Tuning and false positives](docs/tuning.md) | Making it quiet without making it blind |
| [Dashboard and API](docs/dashboard-and-api.md) | Gates, endpoints, CSRF, CSV export |
| [Monitoring and alerts](docs/monitoring.md) | Live traffic, alerts to Slack, a signed webhook and mail, Cloudflare, Prometheus |
| [Behind Cloudflare, on Apache](docs/cloudflare-apache.md) | The client address, closing the origin, Apache limits, PHP-FPM, the Cloudflare rules that complement this package |
| [Performance](docs/performance.md) | What it adds to a request, the load test, and how to keep it fast |
| [Operations](docs/operations.md) | Commands, exports, blocking recipe, events, Slack, queue, retention |
| [Privacy and redaction](docs/privacy-and-redaction.md) | What is stored, what is masked, what leaves the server |
| [AI-related threats](docs/ai-threats.md) | LLM-infrastructure probes, LLM-safe logs, actor signals and score |
| [Security model](docs/security-model.md) | What it is, what it is not, and its limits |
| [UPGRADING.md](UPGRADING.md) | Moving from 1.x to 2.0, and from `jayanta/laravel-threat-detection` |
| [CHANGELOG.md](CHANGELOG.md) | What changed |

## Development

```bash
git clone https://github.com/dhanush167/laravel-rampart
cd laravel-rampart
composer install
composer check      # Pint, PHPStan level 8 (no baseline), PHPUnit
```

See [CONTRIBUTING.md](CONTRIBUTING.md). A few MySQL and PostgreSQL tests need a
server and are skipped unless you opt in, so run them yourself when you change a
query or a migration. CI runs them on MySQL, MariaDB and PostgreSQL.

To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open a
public issue for one.



## Credits


> **A maintained fork.** This package is based on
> [`jayanta/laravel-threat-detection`](https://github.com/jay123anta/laravel-threat-detection)
> by Jay Anta (MIT) and builds on its code and test suite. See
> [Credits](#credits) for who did what and [CHANGELOG.md](CHANGELOG.md) for what
> changed. Coming from the original? Read [UPGRADING.md](UPGRADING.md) first:
> the package name, namespace and access control changed.




- [Dhanushka](https://github.com/dhanush167), maintainer of this fork.
- [Jay Anta](https://github.com/jay123anta), author of the original package this
  is built on.
- [David van der Tuijn](https://github.com/davidvandertuijn), Laravel 13 support,
  post-match validators (Luhn, Verhoeff) and rich custom patterns, contributed to
  the original.

Third-party code in the dashboard is listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

MIT. See [LICENSE](LICENSE). The original copyright notice is retained as the
license requires.
