<?php

/*
 * A minimal Laravel application for the load test: the framework's own defaults,
 * this package, three routes, and nothing else. Its writable state (a SQLite
 * file, the cache, the log) lives in the system temp directory, so the web
 * server's user can write it without the repository being writable.
 *
 * The firewall mode comes from the X-Bench-Mode header (off, monitor, enforce),
 * so one server can be measured in all three, interleaved.
 */

use Dhanush167\ThreatDetection\Bench\TimedFirewall;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

require __DIR__ . '/../../../vendor/autoload.php';
require __DIR__ . '/../src/TimedFirewall.php';

$state = sys_get_temp_dir() . '/threat-detection-loadtest';
$mode = strtolower((string) ($_SERVER['HTTP_X_BENCH_MODE'] ?? 'off'));
$mode = in_array($mode, ['off', 'monitor', 'enforce'], true) ? $mode : 'off';

// Laravel's own cache files (the package manifest and friends) go there too.
foreach (['APP_SERVICES_CACHE' => 'services.php', 'APP_PACKAGES_CACHE' => 'packages.php', 'APP_CONFIG_CACHE' => 'config.php', 'APP_ROUTES_CACHE' => 'routes.php', 'APP_EVENTS_CACHE' => 'events.php'] as $key => $file) {
    $_ENV[$key] = $_SERVER[$key] = $state . '/' . $file;
    putenv("{$key}={$state}/{$file}");
}

$app = Application::configure(basePath: dirname(__DIR__))
    ->withProviders([ThreatDetectionServiceProvider::class])
    ->withRouting(using: function () {
        Route::get('/clean', fn (Request $r) => response()->json(['products' => [['id' => 42, 'name' => 'Blue running shoes', 'price' => 59.99]], 'page' => (int) $r->query('page', 1)]));
        Route::post('/api/orders', fn (Request $r) => response()->json(['ok' => true, 'items' => count((array) $r->input('items', []))]));
        Route::get('/search', fn (Request $r) => response()->json(['q' => (string) $r->query('q'), 'results' => []]));

        // Asked once before measuring: numbers from a server that cannot reach its
        // database or has no OPcache measure the wrong thing.
        Route::get('/bench-health', function () {
            try {
                DB::table('threat_logs')->count();
                $db = 'ok';
            } catch (Throwable $e) {
                $db = $e->getMessage();
            }

            return response()->json([
                'db' => $db,
                'opcache' => function_exists('opcache_get_status') && is_array(@opcache_get_status(false)),
                'counters' => CounterStoreFactory::resolve()?->name(),
                'database' => DB::connection()->getDriverName(),
                'php' => PHP_VERSION,
                'sapi' => PHP_SAPI,
            ]);
        });
    })
    ->withMiddleware(function (Middleware $middleware) use ($mode) {
        if ($mode !== 'off') {
            $middleware->append(TimedFirewall::class);
        }
    })
    ->withExceptions(function (Exceptions $exceptions) {})
    ->create();

$app->useStoragePath($state . '/storage');

$app->afterLoadingEnvironment(function () use ($app, $state, $mode) {
    $app->booting(function () use ($app, $state, $mode) {
        // MySQL when the state directory holds a connection for it (a database.php
        // returning Laravel's connection array), SQLite otherwise.
        $mysql = is_file($state . '/database.php') ? require $state . '/database.php' : null;

        if (is_array($mysql)) {
            $app['config']->set('database.connections.mysql', $mysql);
        }

        $app['config']->set([
            'database.default' => is_array($mysql) ? 'mysql' : 'sqlite',
            'app.key' => 'base64:' . base64_encode(str_repeat('b', 32)),
            'app.env' => 'production',
            'app.debug' => false,
            'database.connections.sqlite' => ['driver' => 'sqlite', 'database' => $state . '/bench.sqlite', 'prefix' => '', 'foreign_key_constraints' => false],
            'cache.default' => 'file',
            'cache.stores.file' => ['driver' => 'file', 'path' => $state . '/storage/framework/cache'],
            'session.driver' => 'array',
            'logging.default' => 'single',
            'logging.channels.single' => ['driver' => 'single', 'path' => $state . '/storage/logs/laravel.log', 'level' => 'warning'],
            'threat-detection.enabled_environments' => null,
            'threat-detection.firewall.mode' => $mode === 'off' ? 'monitor' : $mode,
            'threat-detection.dashboard.enabled' => false,
            'threat-detection.api.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.queue.enabled' => false,
        ]);
    });
});

return $app;
