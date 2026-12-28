# Performance

What the package adds to a request, how that was measured, and what to expect on
your own servers.

## The short answer

On a clean request with the firewall registered, expect **about 1.3 to 1.7 ms** of
added time at the median on Apache with PHP-FPM and OPcache, plus one counter-store
round trip for each rate limit that applies. A refused attack costs about 2 ms. The
detection writes, the log lines and the statistics happen after the response has been
sent.

The target set for this project was **p99 under 2 ms on a clean request and under
5 ms on a refused one**. It is met at the median, and at p99 for a refused request
(4.3 to 5.4 ms, about on the line). A clean request's p99 is 3.4 to 4.7 ms, outside it;
its p90 is 2 to 2.8 ms. These were measured on a desktop machine, not a dedicated
server; run the load test on a server like yours before relying on them.

## Two benchmarks, measuring different things

| | What it measures | Run it |
|---|---|---|
| `tests/Benchmark` | The package's code in one warm process, request after request. Good for comparing two versions of the code; it leaves out everything a fresh request has to set up. | `composer bench` |
| `bench/loadtest` | Real HTTP requests to a minimal Laravel 12 application, served by a real server, in `off`, `monitor` and `enforce` mode, interleaved. | see below |

The difference matters. Under PHP-FPM or mod_php every request starts with no PHP
state, so anything the package builds (the rule set, the ban list) is built again on
every request. The first benchmark cannot see that, and an earlier version of this
package was judged on it alone: it measured 0.4 ms per request, while building the rules
alone took 1.3 to 3.3 ms of every real request. The load test found that, and Phase 6
removed most of it with a rule cache (see the [changelog](../CHANGELOG.md)).

## Running the load test

Serve `bench/loadtest/public` with PHP-FPM or Apache (local addresses only), or use
PHP's own server:

```bash
PHP_CLI_SERVER_WORKERS=4 php -d opcache.enable_cli=1 -S 127.0.0.1:8099 -t bench/loadtest/public
```

```bash
php bench/loadtest/run.php --base=http://127.0.0.1:8099/index.php --requests=100 --rounds=5 --concurrency=4
```

It first asks the server whether it can reach its database and whether OPcache is on,
and refuses to measure a server that cannot reach its database, because the numbers
would describe a failure path. Its state (the cache, the log, and a SQLite file unless
told otherwise) lives in `threat-detection-loadtest` in the system temp directory.

To use MySQL instead, put a `database.php` there that returns a Laravel connection
array (`'driver' => 'mysql'`, host, database, username, password). The setup creates
the package's tables in it. Use a database and a user that exist only for this.

Two numbers are reported for each scenario:

- **firewall p50, p90, p99**: the middleware's own time, measured inside the server
  with the application's time taken out (the `X-Firewall-Cost-Us` header). This is
  what the budget is checked against, and the script exits 1 when it is missed.
- **e2e and +p50**: what the client saw, and how much more than with the package off.
  This includes the server's own noise.

## Measured results

A desktop machine with 14 cores and the usual desktop load, the file cache (on
which rate limits and bans were not counted at the time), 4 requests at a time.

**Apache 2.4.58 with PHP-FPM 8.4.27, OPcache on, MariaDB 10.4.** Two runs of 500
requests per mode and scenario; the ranges are across them.

| Scenario | Mode | firewall p50 | firewall p90 | firewall p99 |
|---|---|---|---|---|
| clean GET | monitor | 1.2 to 1.3 ms | 2.0 to 2.1 ms | 3.4 to 3.9 ms |
| clean GET | enforce | 1.3 to 1.4 ms | 2.3 ms | 3.8 to 4.3 ms |
| clean JSON POST | enforce | 1.6 ms | 2.6 to 2.8 ms | 3.8 to 4.7 ms |
| SQL injection | monitor | 1.8 ms | 2.6 to 3.0 ms | 3.9 to 4.1 ms |
| SQL injection, refused | enforce | 2.1 to 2.2 ms | 2.7 to 3.5 ms | 4.3 to 5.4 ms |

Every refused attack was recorded in MySQL, after the response. Bans were not counted on
the file cache when this was measured, so each refusal is a row; they are now, on any
cache, and a repeat offender costs a cache lookup instead.

A refused attack cost 4.5 to 5 ms at p50 and about 10 ms at p99 before it was profiled.
Three things were in the visitor's time and are not now: a query asking whether the log
table had the rule columns (the write itself was already after the response), the
"Threat Detected" line in `laravel.log`, and building the session guard to find no user.
The JSON block response is also built without the view engine. An HTML block page still
renders a Blade view, about 0.5 ms.

**PHP's built-in server with 4 workers, PHP 8.2.12, OPcache on, SQLite**, three runs,
for comparison: clean GET in enforce mode 1.0 to 1.9 ms at p50 and 3.8 to 6.0 ms at
p99; a refused attack 2.4 to 5.3 ms at p50.

Before the Phase 6 changes, building the rules alone took 1.3 to 3.3 ms of every
request, timed inside Apache. (An earlier end-to-end figure of about 3.3 ms was taken
while the server could not reach its database, so it is not a fair comparison.)

One request at a time ran slower in every mode, the package off included (the CPU
clocking down when it is nearly idle), so the 4-at-a-time runs are the ones shown.

Not measured: Redis (rate limits add a round trip each; see
[Limits](rate-limiting.md#rate-limits)), a dedicated server, Laravel 13.

## Making it faster on your server

- **Run OPcache.** Without it every request compiles the package again.
- **Keep the storage directory writable by the web server.** The built rule set is kept
  as a PHP file in `storage/framework/cache` (`rules.cache`), and the ban list in the
  cache store. If either cannot be written, the work is redone on every request, and
  the log says so once an hour.
- **Use Redis or Memcached** for the counters if you use rate limits: on the `database`
  cache each limited request costs a few queries, and APCu counts per server.
- **Register only one of the two middlewares.** `FirewallMiddleware` does everything
  `ThreatDetectionMiddleware` does.
