<?php

namespace Dhanush167\ThreatDetection\Tests;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;

/**
 * An application with the firewall in enforce mode, a log, the rule columns and
 * the ban table, and a few routes behind FirewallMiddleware.
 */
abstract class FirewallTestCase extends TestCase
{
    protected const UNION = "1' UNION SELECT password FROM users-- -";

    protected const CLIENT = '203.0.113.50';

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();
        $this->addRuleColumns();
        (require __DIR__ . '/../database/migrations/create_threat_bans_table.php.stub')->up();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled_environments' => null,
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.ddos.threshold' => PHP_INT_MAX,
            'threat-detection.firewall.mode' => 'enforce',
            'threat-detection.skip_paths' => ['health'],
        ]);

        Route::middleware('threat-detection.firewall')->group(function () {
            Route::any('/p', fn () => 'ok');
            Route::any('/api/p', fn () => 'ok');
            Route::any('/health', fn () => 'ok');
            Route::any('/webhooks/x', fn () => 'ok');
            Route::any('/login', fn () => 'ok');
        });

        Cache::flush();
    }

    protected function attack(string $path = '/p', string $ip = self::CLIENT, array $headers = []): TestResponse
    {
        return $this->call('GET', $path . '?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => $ip] + $headers);
    }

    protected function clean(string $path = '/p', string $ip = self::CLIENT): TestResponse
    {
        return $this->call('GET', $path . '?q=hello', [], [], [], ['REMOTE_ADDR' => $ip]);
    }

    /** @return array<int, object> */
    protected function rows(): array
    {
        return DB::table('threat_logs')->orderBy('id')->get()->all();
    }
}
