# Contributing

Thanks for helping. This is a security package, so a few things matter more here
than in a typical library. They are all listed below.

## Getting set up

```bash
git clone https://github.com/dhanush167/laravel-rampart
cd laravel-rampart
composer install
composer test
```

You need PHP 8.4 or newer. CI runs the suite on PHP 8.4 and 8.5 against
Laravel 12 and 13; locally you get whichever version Composer resolves. The default test database is in-memory SQLite, so the PHP
`pdo_sqlite` extension is required.

## Before you open a pull request

```bash
composer check     # lint, static analysis and tests
```

Or individually:

| Command | What it does |
|---|---|
| `composer test` | PHPUnit |
| `composer lint` | Pint style check (writes nothing) |
| `composer format` | Pint, writes fixes |
| `composer analyse` | PHPStan level 8 |

CI runs all three. PHPStan has no baseline: please fix the error rather than
ignoring it, and if a finding really is a false positive, say why in the pull
request.

### The database tests

A few tests need a real server, because SQLite accepts almost any schema and
query and so proves little about the engines most installs run. They are skipped
unless you opt in, so run them when you change a query or a migration. CI runs
them on MySQL, MariaDB and PostgreSQL:

```bash
# MySQL / MariaDB (strict mode); use a scratch database
THREAT_DETECTION_MYSQL=1 THREAT_DETECTION_MYSQL_HOST=127.0.0.1 \
THREAT_DETECTION_MYSQL_DATABASE=threat_detection_test \
THREAT_DETECTION_MYSQL_USERNAME=root THREAT_DETECTION_MYSQL_PASSWORD= \
  vendor/bin/phpunit

# PostgreSQL: THREAT_DETECTION_PGSQL=1 with the same _HOST, _PORT, _DATABASE,
# _USERNAME and _PASSWORD suffixes
```

They drop and create tables in that database. Never point them at data you want
to keep.

## Things specific to this package

**Detection must stay passive, and enforcement must stay opt-in.**
`ThreatDetectionMiddleware` never blocks, filters or modifies a request, and every
middleware here swallows its own exceptions so a bug can never take someone's site
down. Refusing requests is the job of `FirewallMiddleware` alone, which defaults to
`monitor`, fails open, and refuses only on a decision made by `DecisionEngine`. A
pull request that makes any other code path abort a request will not be merged, and
one that makes the firewall fail closed will not either.

**A new pattern needs a full-cycle test.** Not a regex assertion: an HTTP request
through the middleware, asserting on what lands in `threat_logs`. Unit assertions
have repeatedly passed while the same pattern failed on a real request, because
the pre-screen or category gate dropped it first. See
`tests/Feature/DetectionGapRegressionTest.php`.

**Prove the false-positive side too.** Any new pattern should come with a test
showing what it does *not* match. The costliest bugs in this package's history
were patterns firing on ordinary traffic: a Chrome user agent read as SSRF,
timestamps read as personal data.

**Don't store what you detect.** If a pattern matches something sensitive, add its
label to `redact.labels` so the value is masked before it is written.

**Prove a test can fail.** For a bug fix, run the new test against the old code
and watch it go red, or break the fix on purpose and watch it go red. Several
tests here exist because an earlier one passed vacuously.

**Documentation is part of the change.** Settings, commands, routes and
environment variables are checked against `docs/` by a test, so adding one
without documenting it fails the build. Claims about research must match what
the cited source actually says; if you cannot confirm a figure, leave it out.
Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) for
anything a user would notice.

## Style

Pint with the `laravel` preset. Test methods are `snake_case` and read as
sentences (`detected_pii_is_not_written_to_the_payload`). Comments explain *why*
a thing is the way it is, especially when the reason is a failure someone hit.

## Reporting a vulnerability

Do not open an issue. See [SECURITY.md](SECURITY.md).

## Why `illuminate/foundation` isn't in `composer.json`

The package uses foundation-provided helpers (`config()`, `response()`, `abort()`,
`dispatch()`) and `Illuminate\Foundation\Events\Dispatchable`, so you would
expect it in `require`. It is not published as a standalone Composer package, so
a constraint on it cannot be resolved. Every consumer has `laravel/framework`,
which provides foundation along with every other `illuminate/*` component.
Please do not "fix" this by adding the constraint.
