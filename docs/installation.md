# Installation guide

From an empty `composer require` to a checked, working install. About ten minutes.

1. [What you need](#what-you-need)
2. [Install the package](#install-the-package)
3. [Create the tables](#create-the-tables)
4. [Register the middleware](#register-the-middleware)
5. [Make sure the scheduler runs](#make-sure-the-scheduler-runs)
6. [Give it a counter backend](#give-it-a-counter-backend)
7. [Open the dashboard (optional)](#open-the-dashboard-optional)
8. [Check it, and try it](#check-it-and-try-it)
9. [Turning enforcement on](#turning-enforcement-on)
10. [Updating and removing](#updating-and-removing)
11. [Troubleshooting](#troubleshooting)

## What you need

| | |
|---|---|
| PHP | **8.4 or newer**, for the command line as well as the web server |
| Laravel | 12 or 13 |
| Database | MySQL, PostgreSQL or SQLite (anything Laravel supports) |
| Cache | Any driver works for detection, bans, login protection and rate limits. The flood check and the traffic charts need **Redis or Memcached**, or APCu on a single server ([step 6](#give-it-a-counter-backend)) |
| Scheduler | The Laravel scheduler running every minute, for statistics, retention and alerts ([step 5](#make-sure-the-scheduler-runs)) |

Check the PHP that **Composer** will use, which is not always the one your web server uses:

```bash
php -v
```

On a LAMPP or XAMPP machine, `/opt/lampp/bin/php` may be older than the system `php`. If
Composer says a package "requires php ^8.4", run it with the newer one.

## Install the package

Pick **one** of the three ways.

### A. From GitHub

The package is installed from its GitHub repository. Tell Composer where it is, then require it:

```bash
composer config repositories.rampart vcs https://github.com/dhanush167/laravel-rampart
composer require dhanush167/laravel-rampart:dev-main
```

`:dev-main` is needed because no release is tagged yet: without it Composer finds no stable version
and stops. If `dhanush167/laravel-threat-detection` is installed already, that is this package under
its old name: [swap it](../UPGRADING.md#the-package-has-a-new-name) instead.

What to put after the package name:

| You want | Require |
|---|---|
| The code this guide describes, the latest on `main` | `dev-main` |
| Another branch | `dev-` and the branch name |
| A fixed release, once one is tagged | `^2.0` (see [tagging a release](#tagging-a-release)) |

A `dev-` version follows the branch: `composer update dhanush167/laravel-rampart` pulls
whatever is on it now. `composer.lock` holds the commit you have until then, so commit that file and
deploy with `composer install`. Once a release is tagged, use the tag in production.

The repository is public, so Composer needs no credentials.

### B. From a folder on your machine

For developing the package itself, or trying a change before it is pushed:

```bash
composer config repositories.rampart path /path/to/laravel-rampart
composer require dhanush167/laravel-rampart @dev
```

Composer symlinks the folder into `vendor/`, so edits show up straight away.

### C. From Packagist

**Not available yet.** Once the package is listed on [packagist.org](https://packagist.org) (submit
the GitHub URL there, once) and a release is tagged, the repository line is not needed:

```bash
composer require dhanush167/laravel-rampart
```

Laravel finds the service provider and the `ThreatDetection` facade by itself.

### Tagging a release

Tags are what let people write `^2.0`. After merging to `main`:

```bash
git tag -a v2.0.0 -m "2.0.0"
git push origin v2.0.0
```

## Create the tables

**This step is required.** Without it detections have nowhere to go.

```bash
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
```

That creates the detections table, and the tables for exclusion rules (and their audit
log), bans, actor signals and traffic statistics. Publishing again is safe: migrations
already published are skipped, so run both commands after every update.

On a table with millions of rows, run the migrations in a quiet period: one of them adds indexes.

Optionally publish the config. It works with its defaults, and you only need the file to
change something that has no environment variable ([Configuration](configuration.md)):

```bash
php artisan vendor:publish --tag=threat-detection-config
```

## Register the middleware

In `bootstrap/app.php`, **globally** (not in the `web` or `api` group, which only run once a
route has matched, so a probe for `/.env` or `/wp-admin` would never be seen).

**To record attacks and refuse nothing**, the safe way to start:

```php
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;

->withMiddleware(function (Middleware $middleware) {
    $middleware->append(ThreatDetectionMiddleware::class);
})
```

**To be able to refuse attacks, ban repeat offenders and rate limit**, use the firewall
middleware *instead* (not as well):

```php
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;

->withMiddleware(function (Middleware $middleware) {
    $middleware->append(FirewallMiddleware::class);
})
```

It starts in `monitor` mode: it judges every request, records what it **would** have refused,
and refuses nothing until you say so ([step 9](#turning-enforcement-on)).

Three details that matter:

- **`append`, not `prepend`.** It has to run after `TrustProxies`, or behind a load balancer
  or Cloudflare every visitor looks like the same address.
- **Behind Cloudflare,** set `THREAT_DETECTION_CLOUDFLARE=true`. It is off by default.
- **Behind a proxy or Cloudflare,** tell Laravel which proxies to trust, or the client address
  will be wrong. See [Behind Cloudflare, on Apache](cloudflare-apache.md).

## Make sure the scheduler runs

Statistics, the retention purge, alert digests and the Cloudflare sync are scheduled tasks. Add
this once to the server's crontab (`crontab -e`):

```cron
* * * * * cd /path/to/your-app && php artisan schedule:run >> /dev/null 2>&1
```

Use the PHP 8.4 binary here too. Without it nothing breaks: the dashboard's charts stay empty
and the doctor says why.

## Give it a counter backend

Detection, bans, login protection and rate limits work on any cache. **The flood check and the
traffic charts count every request**, so they need one that can do that cheaply:

| You have | Do |
|---|---|
| Redis or Memcached | Nothing: set `CACHE_STORE=redis` (or `memcached`), and it is used |
| One server, no Redis | Install and enable the APCu extension; it is picked up automatically |
| Only the `file` or `database` cache | The flood check and the charts are off, and the doctor says so. Everything else is counted in that cache |

`THREAT_DETECTION_COUNTER_DRIVER` chooses explicitly (`auto`, `cache`, `apcu`, `none`); see
[Counters](operations.md#counters-and-the-flood-check). With several web servers, use Redis or
Memcached so they share one count.

## Open the dashboard (optional)

It is off, and when on it is **closed to everyone** until you say who may open it. In `.env`:

```env
THREAT_DETECTION_DASHBOARD=true
```

In `app/Providers/AppServiceProvider.php`:

```php
use App\Models\User;
use Illuminate\Support\Facades\Gate;

public function boot(): void
{
    // View the dashboard and read the data
    Gate::define('viewThreatDetection', fn (?User $user) => $user?->is_admin === true);

    // Lift a ban, pause enforcement, mark a false positive: these change what the firewall does
    Gate::define('manageThreatDetection', fn (?User $user) => $user?->is_admin === true);
}
```

Replace `is_admin` with however your application tells administrators apart. Then open
`/threat-detection`. Until you define the gates, only the `local` environment can get in, so a
production site that forgot them is closed, not open. More in
[Dashboard and API](dashboard-and-api.md).

## Check it, and try it

```bash
php artisan threat-detection:doctor
```

The doctor finds the failures that look exactly like "no attacks": a table missing a column,
middleware that is not applied, no counter backend, a scheduler that never ran, a dashboard
nobody can open. It prints the fix for each, and exits non-zero on a real failure, so it is
safe in a deploy script.

Then send yourself an attack and look for it (a local development server, here):

```bash
php artisan serve
curl "http://localhost:8000/?q=%27%20UNION%20SELECT%20password%20FROM%20users--"
curl "http://localhost:8000/.env"
php artisan threat-detection:stats
```

You should see rows for the injection and for the `/.env` probe. See
[Try it](../README.md#try-it) for what to expect and why repeats are not recorded again.

## Turning enforcement on

Do this last, and slowly. With `FirewallMiddleware` registered:

1. **Stay in `monitor` mode for a week** (the default). Then ask whether it is safe:

   ```bash
   php artisan threat-detection:ready
   ```

   It shows who enforcement *would* have refused, points out who of them may be a real visitor,
   and says yes or not yet ([more](enforcement.md#is-it-safe-to-turn-on)).
2. **Tune** whatever is wrong. It prints the command for each, and [Tuning](tuning.md) has the rest.
3. **Make sure the address is right.** Check `TrustProxies`, and that the doctor is quiet about it.
4. **Enforce one area first.** List it in `firewall.enforce_paths` in the config (for example
   `['api/*']`): in monitor mode, those paths are enforced and the rest are only watched.
   When that has been quiet, enforce everything:

   ```env
   THREAT_DETECTION_FIREWALL=enforce
   ```

5. **Know the emergency stop**: `php artisan threat-detection:enforcement pause` stops all
   refusals at once (detection goes on) and `resume` ends it.

The full picture is in [Enforcement](enforcement.md).

## Updating and removing

**Update:**

```bash
composer update dhanush167/laravel-rampart
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
php artisan config:clear
php artisan queue:restart
php artisan threat-detection:doctor
```

Then reload PHP-FPM or Apache, so OPcache drops the old code. If you update a clone with `git pull`
([way B](#b-from-a-folder-on-your-machine)) instead of Composer, run `composer dump-autoload -o` in
your application afterwards, or new classes may not be found.

On a live site, go through [what to check first](../README.md#updating): Cloudflare, a published
config, and enforcement without Redis, Memcached or APCu.

Read the [changelog](../CHANGELOG.md) and [UPGRADING](../UPGRADING.md) first when the major
version changes. If you published the config, compare it with the shipped one: the doctor lists
options your copy is missing.

**Remove:**

1. Take the middleware out of `bootstrap/app.php`.
2. `composer remove dhanush167/laravel-rampart`
3. Delete `config/threat-detection.php` if you published it.
4. Drop the tables if you no longer want the data: `threat_logs`, `threat_exclusion_rules`,
   `threat_exclusion_audit`, `threat_actor_signals`, `threat_bans`, `threat_stats_minute`, and
   the migration rows that created them.

If you used the Cloudflare sync, run `php artisan threat-detection:edge-sync --remove-all`
**before** removing the package, to take its entries off your Cloudflare list
([details](monitoring.md#cloudflare)).

## Troubleshooting

| You see | Cause and fix |
|---|---|
| `Could not find package dhanush167/laravel-rampart` | Composer does not know where it is. Run the `composer config repositories...` line from [step 2](#a-from-github) first |
| `Could not find a version of package dhanush167/laravel-rampart matching your minimum-stability` | No release is tagged yet. Require `dhanush167/laravel-rampart:dev-main` |
| `requires php ^8.4` | Composer is running an older PHP. Check `php -v`, and run Composer with the 8.4 binary |
| `Your requirements could not be resolved` mentioning `illuminate/support` | The application is on Laravel 11 or older. The package needs 12 or 13 |
| No rows appear, and `laravel.log` has an error about the table | The migrations were not run ([step 3](#create-the-tables)) |
| No rows appear, and no error | Detection is skipped outside `enabled_environments` (`production`, `staging`, `local` by default), for whitelisted addresses, and for a repeat of the same attack within five minutes. The doctor says which |
| Every row has the same address, or a Cloudflare one | The proxy is not trusted, or the site is behind Cloudflare and `THREAT_DETECTION_CLOUDFLARE=true` is not set. See [Behind Cloudflare, on Apache](cloudflare-apache.md) |
| The doctor says DDoS detection is off | [Step 6](#give-it-a-counter-backend). Detection, bans and rate limits are unaffected |
| The doctor warns that statistics were never rolled up | The scheduler is not running ([step 5](#make-sure-the-scheduler-runs)) |
| The dashboard answers 403 | The gates are not defined, or refuse you ([step 7](#open-the-dashboard-optional)) |
| A warning about the cache not being writable | The web server's user cannot write to `storage/`. Fix its permissions; the package works without but is slower |
| Real visitors are being refused | Switch back at once with `php artisan threat-detection:enforcement pause`, then see [Tuning](tuning.md) |

Still stuck? Run `php artisan threat-detection:doctor` and open an issue with its output, after
reading it through for anything private. Security problems go through
[SECURITY.md](../SECURITY.md) instead, never a public issue.

For a production checklist see [Going to production](operations.md#going-to-production).
