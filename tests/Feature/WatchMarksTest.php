<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Dhanush167\ThreatDetection\Stats\WatchMarks;
use Dhanush167\ThreatDetection\Tests\MonitoredSiteTestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

/**
 * An empty log is what a quiet week looks like and what a firewall that was never
 * switched on looks like. The marks are what tells the two apart.
 */
class WatchMarksTest extends MonitoredSiteTestCase
{
    /** @return array<int, string> */
    private function marks(): array
    {
        return DB::table('threat_stats_minute')->where('dimension', WatchMarks::DIMENSION)->orderBy('minute')->pluck('minute')->all();
    }

    #[Test]
    public function one_mark_is_left_on_each_day_something_is_recorded(): void
    {
        $this->on('2026-06-01 09:15:42')->visit('/.env');
        $this->on('2026-06-01 17:00:00')->visit('/.env', ip: '198.51.100.7');
        $this->on('2026-06-03 00:00:10')->visit('/.env');

        $this->assertSame(['2026-06-01 09:15:00', '2026-06-03 00:00:00'], $this->marks());

        $span = $this->app->make(WatchMarks::class)->span();

        $this->assertSame('2026-06-01 09:15:00', $span['first']->toDateTimeString());
        $this->assertSame('2026-06-03 00:00:00', $span['last']->toDateTimeString());
    }

    #[Test]
    public function a_clean_request_leaves_none(): void
    {
        $this->visit('/search?q=shoes', self::BROWSER)->assertOk();

        $this->assertSame([], $this->marks());
        $this->assertNull($this->app->make(WatchMarks::class)->span());
    }

    #[Test]
    public function losing_the_cache_does_not_lose_the_beginning(): void
    {
        $this->on('2026-06-01 09:00:00')->visit('/.env');
        Cache::flush();
        $this->on('2026-06-01 10:00:00')->visit('/.env');

        $this->assertSame('2026-06-01 09:00:00', $this->marks()[0]);
    }

    #[Test]
    public function they_outlive_the_statistics(): void
    {
        $this->visit('/.env');
        DB::table('threat_stats_minute')->insert(['minute' => '2026-06-01 09:00:00', 'dimension' => 'requests', 'count' => 5]);

        $this->on('2026-12-01 09:00:00');
        $this->app->make(StatsRollup::class)->purge();

        $this->assertSame(['2026-06-01 09:00:00'], $this->marks());
        $this->assertSame(0, DB::table('threat_stats_minute')->where('dimension', 'requests')->count());
    }

    #[Test]
    public function the_dashboard_does_not_take_them_for_traffic(): void
    {
        $this->visit('/.env');

        $report = $this->app->make(TrafficReport::class);

        $this->assertNotEmpty($this->marks());
        $this->assertSame([], $report->series(24));
        $this->assertSame(0, array_sum($report->window(60)));
        $this->assertSame([], $report->totals());
    }

    #[Test]
    public function without_the_table_nothing_is_said_and_it_begins_soon_after_the_migration(): void
    {
        Schema::drop('threat_stats_minute');
        Log::spy();

        $this->on('2026-06-01 09:00:00')->visit('/.env');

        Log::shouldNotHaveReceived('error');

        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();

        $this->on('2026-06-01 09:05:00')->visit('/.env', ip: '198.51.100.7');
        $this->assertSame([], $this->marks(), 'it asked again at once: with no table that is a failing query for every detection');

        $this->on('2026-06-01 09:11:00')->visit('/.env', ip: '198.51.100.8');
        $this->assertSame(['2026-06-01 09:11:00'], $this->marks());
    }

    #[Test]
    public function the_passive_middleware_leaves_none(): void
    {
        $kernel = $this->app->make(Kernel::class);

        // Its rows never say `would_block`, so they say nothing about refusing anybody.
        $kernel->setGlobalMiddleware([ThreatDetectionMiddleware::class]);
        $this->visit('/.env');

        // Nor does the firewall behind it: the request had been judged by then.
        $kernel->setGlobalMiddleware([ThreatDetectionMiddleware::class, FirewallMiddleware::class]);
        $this->visit('/.env', ip: '198.51.100.7');

        $this->assertNotEmpty($this->rows());
        $this->assertSame(['logged'], array_values(array_unique(array_column($this->rows(), 'action_taken'))));
        $this->assertSame([], $this->marks());
    }
}
