<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Dhanush167\ThreatDetection\Stats\TrafficStats;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

class TrafficStatsTest extends FirewallTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();

        Carbon::setTestNow(Carbon::parse('2026-06-01 12:00:10', 'UTC'));
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /** Roll up the minute that just ended, and say what it held. */
    private function rolled(int $minutesLater = 1): array
    {
        Carbon::setTestNow(now()->addMinutes($minutesLater));
        $this->app->make(StatsRollup::class)->run();

        return DB::table('threat_stats_minute')->where('minute', '>', StatsRollup::TOTALS_MINUTE)->pluck('count', 'dimension')->all();
    }

    #[Test]
    public function a_clean_request_is_counted_as_a_request_and_nothing_else(): void
    {
        $this->clean();

        $rows = $this->rolled();

        $this->assertSame(1, $rows['requests']);
        $this->assertArrayNotHasKey('detected', $rows);
        $this->assertArrayNotHasKey('blocked', $rows);
    }

    #[Test]
    public function a_refused_attack_is_counted_as_detected_and_blocked_and_names_its_rules(): void
    {
        $this->attack()->assertForbidden();

        $rows = $this->rolled();

        $this->assertSame(1, $rows['requests']);
        $this->assertSame(1, $rows['detected']);
        $this->assertSame(1, $rows['blocked']);
        $this->assertNotEmpty(array_filter(array_keys($rows), fn (string $d) => str_starts_with($d, 'rule:')), 'no rule was counted');
    }

    #[Test]
    public function in_monitor_mode_it_counts_what_would_have_been_refused_and_refuses_nothing(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->attack()->assertOk();

        $rows = $this->rolled();

        $this->assertSame(1, $rows['would_block']);
        $this->assertSame(1, $rows['detected']);
        $this->assertArrayNotHasKey('blocked', $rows);
    }

    #[Test]
    public function a_banned_address_is_counted_as_banned_not_as_blocked(): void
    {
        $this->app->make(BanStore::class)->ban(self::CLIENT, now()->addHour(), 'test');

        $this->clean()->assertForbidden();

        $rows = $this->rolled();

        $this->assertSame(1, $rows['banned']);
        $this->assertArrayNotHasKey('blocked', $rows);
    }

    #[Test]
    public function a_rate_limit_is_counted_as_limited(): void
    {
        config(['threat-detection.limits.policies' => ['p' => ['limit' => 1, 'per' => 60, 'by' => 'ip', 'paths' => ['p']]]]);

        $this->clean()->assertOk();
        $this->clean()->assertStatus(429);

        $rows = $this->rolled();

        $this->assertSame(2, $rows['requests']);
        $this->assertSame(1, $rows['limited']);
    }

    #[Test]
    public function a_measure_is_counted_once_per_request_however_many_times_it_is_asked_for(): void
    {
        $stats = $this->app->make(TrafficStats::class);

        $stats->count('requests');
        $stats->count('requests');
        $stats->flush();

        $this->assertSame(1, $this->rolled()['requests']);
    }

    #[Test]
    public function nothing_is_written_during_the_request_only_after_it(): void
    {
        $stats = $this->app->make(TrafficStats::class);
        $stats->count('requests');

        $minute = intdiv(now()->getTimestamp(), 60);

        $this->assertSame(0, CounterStoreFactory::resolve()->get(TrafficStats::key($minute, 'requests')), 'counted before the response was sent');

        $stats->flush();

        $this->assertSame(1, CounterStoreFactory::resolve()->get(TrafficStats::key($minute, 'requests')));
    }

    #[Test]
    public function the_minute_in_progress_is_never_rolled_up(): void
    {
        $this->clean();

        $this->app->make(StatsRollup::class)->run();

        $this->assertSame(0, DB::table('threat_stats_minute')->count());
    }

    #[Test]
    public function running_the_rollup_twice_does_not_count_a_minute_twice(): void
    {
        $this->clean();
        $this->clean();

        $this->rolled();
        $this->app->make(StatsRollup::class)->run();

        $this->assertSame(2, (int) DB::table('threat_stats_minute')->where('dimension', 'requests')->where('minute', '>', StatsRollup::TOTALS_MINUTE)->sum('count'));
        $this->assertSame(2, $this->app->make(TrafficReport::class)->totals()['requests']);
    }

    #[Test]
    public function a_rollup_that_lost_its_place_does_not_double_the_totals(): void
    {
        $this->clean();

        $this->rolled();

        // The cursor is lost (a cache flush), so the same minute is read again.
        Cache::forget(StatsRollup::CURSOR_KEY);
        Carbon::setTestNow(now()->subMinute()->addSeconds(5)->addMinute());
        $this->app->make(StatsRollup::class)->run();

        $this->assertSame(1, $this->app->make(TrafficReport::class)->totals()['requests']);
    }

    #[Test]
    public function a_late_rollup_catches_up_but_only_as_far_as_the_counters_live(): void
    {
        $this->clean();
        $first = intdiv(now()->getTimestamp(), 60);

        // Twenty minutes pass with no rollup.
        $this->rolled(20);

        $this->assertSame(0, DB::table('threat_stats_minute')->where('dimension', 'requests')->where('minute', '>', StatsRollup::TOTALS_MINUTE)->count(), 'the old minute was counted although its counters were gone');
        $this->assertGreaterThan($first, (int) Cache::get(StatsRollup::CURSOR_KEY));
    }

    #[Test]
    public function the_series_buckets_minutes_and_fills_every_measure(): void
    {
        $this->clean();
        $this->rolled();
        $this->clean();
        $this->rolled();

        $series = $this->app->make(TrafficReport::class)->series(1, 5);

        $this->assertNotEmpty($series);
        $this->assertSame(2, array_sum(array_column($series, 'requests')));

        foreach (StatsRollup::MEASURES as $measure) {
            $this->assertArrayHasKey($measure, $series[0]);
        }
    }

    #[Test]
    public function the_top_rules_carry_their_names(): void
    {
        $this->attack()->assertForbidden();
        $this->rolled();

        $top = $this->app->make(TrafficReport::class)->topRules(1, 5);

        $this->assertNotEmpty($top);
        $this->assertNotSame('', $top[0]['name']);
        $this->assertDoesNotMatchRegularExpression('/^Rule \d+$/', $top[0]['name'], 'a known rule was shown by number');
    }

    #[Test]
    public function an_evasion_check_is_rolled_up_and_named(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->call('GET', '/p?q=..%c0%af..%c0%afetc%c0%afpasswd', [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $rows = $this->rolled();

        $this->assertArrayHasKey('rule:900006', $rows, 'an evasion hit was counted but never rolled up');
        $this->assertContains('Overlong UTF-8 Encoding', array_column($this->app->make(TrafficReport::class)->topRules(1, 20), 'name'));
    }

    /**
     * The general form: whatever rule ids a request is logged with, the rollup
     * reads. A new family of ids that the rollup does not know fails here.
     */
    #[Test]
    public function every_rule_id_a_request_is_logged_with_is_rolled_up(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $attacks = [
            '/p?q=' . urlencode(self::UNION),
            '/p?q=%2527%2520UNION%2520SELECT',
            '/p?q=..%c0%af..%c0%afetc',
            '/p?q=' . urlencode('<script>alert(1)</script>'),
            '/p?q=' . urlencode('a&#x3c;script&#x3e;'),
            '/p?u=' . urlencode('http://169.254.169.254/latest/meta-data/'),
            '/.env',
            '/p?q=' . urlencode('$(id)'),
        ];

        foreach ($attacks as $i => $uri) {
            $this->call('GET', $uri, [], [], [], ['REMOTE_ADDR' => '198.51.100.' . ($i + 1), 'HTTP_USER_AGENT' => 'sqlmap/1.7']);
        }

        $logged = [];

        foreach (DB::table('threat_logs')->pluck('rule_ids') as $ids) {
            foreach (array_filter(explode(',', (string) $ids)) as $id) {
                $logged[(int) $id] = true;
            }
        }

        $this->assertGreaterThan(5, count($logged), 'the corpus no longer reaches enough rules to mean anything');

        $rolled = array_keys($this->rolled());

        foreach (array_keys($logged) as $id) {
            $this->assertContains("rule:{$id}", $rolled, "rule {$id} was logged but not rolled up");
        }
    }

    #[Test]
    public function purging_removes_old_minutes_but_keeps_the_running_totals(): void
    {
        $this->clean();
        $this->rolled();

        Carbon::setTestNow(now()->addDays(40));

        $removed = $this->app->make(StatsRollup::class)->purge();

        $this->assertGreaterThan(0, $removed);
        $this->assertSame(1, $this->app->make(TrafficReport::class)->totals()['requests']);
    }

    /** They were kept under another date, which MySQL and MariaDB refuse (MysqlTrafficStatsTest). */
    #[Test]
    public function totals_from_an_earlier_version_are_kept_and_not_counted_twice(): void
    {
        DB::table('threat_stats_minute')->insert([
            ['minute' => '1970-01-01 00:00:00', 'dimension' => 'requests', 'count' => 100],
            ['minute' => '1970-01-01 00:00:00', 'dimension' => 'banned', 'count' => 7],
        ]);
        $report = $this->app->make(TrafficReport::class);

        $this->assertSame(['banned' => 7, 'requests' => 100], collect($report->totals())->sortKeys()->all());

        $this->clean();
        $this->rolled();
        $this->clean();
        $this->rolled();

        $this->assertSame(['banned' => 7, 'requests' => 102], collect($report->totals())->sortKeys()->all());

        Carbon::setTestNow(now()->addDays(40));
        $this->app->make(StatsRollup::class)->purge();

        $this->assertSame(['banned' => 7, 'requests' => 102], collect($report->totals())->sortKeys()->all());
    }

    #[Test]
    public function with_statistics_off_nothing_is_counted(): void
    {
        config(['threat-detection.stats.enabled' => false]);

        $this->attack();

        $this->assertSame([], $this->rolled());
    }

    #[Test]
    public function a_missing_table_is_not_an_error_for_the_request_or_the_command(): void
    {
        Schema::drop('threat_stats_minute');

        $this->clean()->assertOk();

        $this->artisan('threat-detection:rollup --if-ready')->assertExitCode(0);
        $this->artisan('threat-detection:rollup')->expectsOutputToContain('no threat_stats_minute table')->assertExitCode(1);
    }

    #[Test]
    public function the_command_reports_what_it_did(): void
    {
        $this->clean();
        Carbon::setTestNow(now()->addMinute());

        $this->artisan('threat-detection:rollup')->expectsOutputToContain('Rolled up 1 minute(s)')->assertExitCode(0);
    }

    #[Test]
    public function the_rollup_is_scheduled_every_minute(): void
    {
        $events = collect($this->app->make(Schedule::class)->events())
            ->filter(fn ($event) => str_contains((string) $event->command, 'threat-detection:rollup'));

        $this->assertCount(1, $events);
        $this->assertSame('* * * * *', $events->first()->expression);
    }
}
