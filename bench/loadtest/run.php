<?php

/*
 * The load test (roadmap 6.2): what the package adds to a real request on a real
 * web server, off, in monitor mode and in enforce mode.
 *
 *   php bench/loadtest/run.php --base=http://127.0.0.1/laravel_firewall/bench/loadtest/public/index.php
 *
 * Serve bench/loadtest/public with Apache or PHP-FPM (or, for a rough number,
 * `php -S 127.0.0.1:8099 -t bench/loadtest/public`). The modes are interleaved,
 * round by round, so drift in the machine affects them alike.
 *
 * Two numbers per scenario:
 *   - the firewall's own time, measured inside the server around the middleware
 *     with the application's time taken out (the X-Firewall-Cost-Us header);
 *   - the end-to-end time the client saw, and how much more it was than `off`.
 *
 * The first is precise and is what the budget is checked against: p99 under 2 ms
 * on a clean request and under 5 ms on a refused one. The second includes the
 * server's noise and is reported for context. Exits 1 if the budget is missed.
 */

use Illuminate\Contracts\Console\Kernel;

$options = getopt('', ['base:', 'requests::', 'concurrency::', 'rounds::', 'setup-only']);
$base = rtrim((string) ($options['base'] ?? 'http://127.0.0.1:8099/index.php'), '/');
$perRound = max(10, (int) ($options['requests'] ?? 100));
$concurrency = max(1, (int) ($options['concurrency'] ?? 4));
$rounds = max(1, (int) ($options['rounds'] ?? 5));

const BUDGET_CLEAN_US = 2000;
const BUDGET_REFUSED_US = 5000;

setup();

if (isset($options['setup-only'])) {
    exit(0);
}

$health = json_decode((string) @file_get_contents($base . '/bench-health', false, stream_context_create(['http' => ['header' => "X-Bench-Mode: off\r\n", 'ignore_errors' => true]])), true);

if (!is_array($health) || ($health['db'] ?? null) !== 'ok') {
    fwrite(STDERR, 'The server cannot use its database, so the numbers would measure a failure path: ' . (is_array($health) ? $health['db'] : 'no answer from /bench-health') . "\n");
    exit(2);
}

printf("Server: PHP %s (%s), OPcache %s, database %s, counters %s\n", $health['php'], $health['sapi'], $health['opcache'] ? 'on' : 'OFF', $health['database'] ?? '?', $health['counters'] ?? 'none (no rate limits or bans)');

$scenarios = [
    'clean GET' => ['GET', '/clean?page=2&sort=price', null, false],
    'clean JSON POST' => ['POST', '/api/orders', json_encode(['items' => array_fill(0, 20, ['sku' => 'AB-1234', 'qty' => 2, 'note' => 'Leave it at the door, thanks'])]), false],
    'SQL injection' => ['GET', '/search?q=' . rawurlencode("1' UNION SELECT password FROM users-- -"), null, true],
];
$modes = ['off', 'monitor', 'enforce'];

// Warm up every path (autoloading, the file cache, the SQLite file).
foreach ($modes as $mode) {
    foreach ($scenarios as $scenario) {
        batch($base, $scenario, $mode, 10, $concurrency);
    }
}

$results = [];

for ($round = 1; $round <= $rounds; $round++) {
    $order = $modes;
    shuffle($order);

    foreach ($order as $mode) {
        foreach ($scenarios as $name => $scenario) {
            foreach (batch($base, $scenario, $mode, $perRound, $concurrency) as $sample) {
                $results[$name][$mode]['e2e'][] = $sample['e2e'];
                $results[$name][$mode]['cost'][] = $sample['cost'];
                $results[$name][$mode]['status'][$sample['status']] = ($results[$name][$mode]['status'][$sample['status']] ?? 0) + 1;
            }
        }
    }

    fwrite(STDERR, "round {$round}/{$rounds} done\n");
}

printf("\n%d requests per mode and scenario, %d at a time, server %s\n\n", $perRound * $rounds, $concurrency, $base);

if (!$health['opcache']) {
    echo "OPcache is off on the server, so every request compiles every file again. Production servers run with it on; read these numbers as an upper bound.\n\n";
}
printf("%-16s %-8s %9s %9s %9s %12s %12s %12s %14s  %s\n", 'scenario', 'mode', 'e2e p50', 'e2e p99', '+p50', 'firewall p50', 'firewall p90', 'firewall p99', 'budget (p99)', 'statuses');

$failed = false;

foreach ($results as $name => $byMode) {
    $offP50 = percentile($byMode['off']['e2e'], 50);

    foreach ($modes as $mode) {
        $row = $byMode[$mode];
        $costP99 = percentile($row['cost'], 99);
        $refusing = $mode === 'enforce' && $scenarios[$name][3];
        $budget = $refusing ? BUDGET_REFUSED_US : BUDGET_CLEAN_US;
        $verdict = $mode === 'off' ? '' : ($costP99 <= $budget ? 'ok' : 'OVER');
        $failed = $failed || $verdict === 'OVER';

        ksort($row['status']);

        printf(
            "%-16s %-8s %7.2fms %7.2fms %+7.2fms %10dus %10dus %10dus %14s  %s\n",
            $name,
            $mode,
            percentile($row['e2e'], 50),
            percentile($row['e2e'], 99),
            percentile($row['e2e'], 50) - $offP50,
            percentile($row['cost'], 50),
            percentile($row['cost'], 90),
            $costP99,
            $mode === 'off' ? '' : $verdict . ' (' . $budget . 'us)',
            implode(' ', array_map(static fn ($s, $n) => "{$s}x{$n}", array_keys($row['status']), $row['status']))
        );
    }
}

$offJitter = percentile($results[array_key_first($results)]['off']['e2e'], 99) / max(0.001, percentile($results[array_key_first($results)]['off']['e2e'], 50));

echo "\n" . ($failed ? 'The latency budget was missed.' : 'Within the latency budget.') . "\n";

if ($offJitter > 3) {
    printf("Note: without the package, p99 is %.1f times p50 on this server. A firewall p99 measured here includes that noise; run the gate on a quiet server.\n", $offJitter);
}

exit($failed ? 1 : 0);

/**
 * @param  array{0: string, 1: string, 2: ?string, 3: bool}  $scenario
 * @return array<int, array{e2e: float, cost: int, status: int}>
 */
function batch(string $base, array $scenario, string $mode, int $count, int $concurrency): array
{
    [$method, $path, $body] = $scenario;
    $multi = curl_multi_init();
    $samples = [];
    $queued = 0;
    $active = [];

    $start = function () use (&$queued, &$active, $multi, $base, $method, $path, $body, $mode): void {
        $handle = curl_init($base . $path);
        // A browser's User-Agent: without one every request is a finding of its
        // own, which is not what a clean request is. Expect: off, because curl
        // otherwise waits a second for a 100 Continue some servers never send.
        $headers = ['X-Bench-Mode: ' . $mode, 'Accept: application/json', 'Expect:', 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'];

        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }

        curl_setopt_array($handle, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => 30,
        ]);

        curl_multi_add_handle($multi, $handle);
        $active[(int) $handle] = $handle;
        $queued++;
    };

    while ($queued < min($concurrency, $count)) {
        $start();
    }

    do {
        curl_multi_exec($multi, $running);
        curl_multi_select($multi, 0.05);

        while ($info = curl_multi_info_read($multi)) {
            $handle = $info['handle'];
            $raw = (string) curl_multi_getcontent($handle);
            $headerSize = (int) curl_getinfo($handle, CURLINFO_HEADER_SIZE);
            $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);

            if ($status === 0 || $status >= 500) {
                fwrite(STDERR, "A request failed ({$status}): " . substr($raw, $headerSize, 300) . "\n");
                exit(2);
            }

            preg_match('/^X-Firewall-Cost-Us:\s*(\d+)/mi', substr($raw, 0, $headerSize), $m);

            $samples[] = [
                'e2e' => curl_getinfo($handle, CURLINFO_TOTAL_TIME) * 1000,
                'cost' => (int) ($m[1] ?? 0),
                'status' => $status,
            ];

            curl_multi_remove_handle($multi, $handle);
            unset($active[(int) $handle]);

            if ($queued < $count) {
                $start();
            }
        }
    } while ($running > 0 || $active !== []);

    curl_multi_close($multi);

    return $samples;
}

/** @param  array<int, int|float>  $values */
function percentile(array $values, int $p): float
{
    sort($values);

    return (float) $values[max(0, (int) ceil(count($values) * $p / 100) - 1)];
}

/** The state directory, its database and the package's tables, writable by the web server too. */
function setup(): void
{
    $state = sys_get_temp_dir() . '/threat-detection-loadtest';

    foreach (['', '/storage', '/storage/framework', '/storage/framework/cache', '/storage/framework/views', '/storage/framework/sessions', '/storage/logs'] as $dir) {
        if (!is_dir($state . $dir)) {
            mkdir($state . $dir, 0777, true);
        }

        @chmod($state . $dir, 0777);
    }

    // The web server's user and this one both write here, so everything in it is
    // writable by both, including directories a cache store created earlier.
    umask(0);

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($state, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST) as $item) {
        @chmod((string) $item, $item->isDir() ? 0777 : 0666);
    }

    if (!file_exists($state . '/bench.sqlite')) {
        touch($state . '/bench.sqlite');
    }

    @chmod($state . '/bench.sqlite', 0666);

    $app = require __DIR__ . '/bootstrap/app.php';
    $app->make(Kernel::class)->bootstrap();

    foreach (glob(__DIR__ . '/../../database/migrations/*.stub') ?: [] as $stub) {
        try {
            (require $stub)->up();
        } catch (Throwable $e) {
            // Most stubs are safe to run twice; the one that is not has already run.
            if (!str_contains($e->getMessage(), 'already exists')) {
                throw $e;
            }
        }
    }

    // A fresh log each run, so the numbers are not measured against a growing table.
    $app['db']->table('threat_logs')->delete();
}
