<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Dhanush167\ThreatDetection\Stats\TrafficStats;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Traffic statistics on a real MySQL or MariaDB server.
 *
 * SQLite takes any text for a date. A TIMESTAMP does not: it starts at 1970-01-01
 * 00:00:01 UTC, so the running totals, which were kept under the first of January
 * 1970, could not be stored where the server's time zone is UTC or ahead of it, and
 * the minute they came with was lost as well. And in the table that MySQL before 8 and
 * MariaDB before 10.10 make, that column moves to the current time by itself whenever
 * the count beside it changes, as a running total does every minute.
 *
 * Skipped unless THREAT_DETECTION_MYSQL=1, like the other files in this directory.
 */
class MysqlTrafficStatsTest extends TestCase
{
    private const TABLE = 'threat_stats_minute';

    protected function setUp(): void
    {
        parent::setUp();

        if (env('THREAT_DETECTION_MYSQL') !== '1') {
            $this->markTestSkipped('Set THREAT_DETECTION_MYSQL=1 and point the connection at a scratch database to run these.');
        }

        try {
            DB::connection('mysql_scratch')->select('SELECT 1');
        } catch (\Throwable $e) {
            $this->markTestSkipped('No MySQL/MariaDB server answered: ' . $e->getMessage());
        }

        Schema::dropIfExists(self::TABLE);
        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();

        config(['cache.default' => 'array']);
        Carbon::setTestNow(Carbon::parse('2026-06-01 12:00:10', 'UTC'));
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('database.default', 'mysql_scratch');
        $app['config']->set('database.connections.mysql_scratch', [
            'driver' => 'mysql',
            'host' => env('THREAT_DETECTION_MYSQL_HOST', '127.0.0.1'),
            'port' => env('THREAT_DETECTION_MYSQL_PORT', '3306'),
            'database' => env('THREAT_DETECTION_MYSQL_DATABASE', 'threat_detection_test'),
            'username' => env('THREAT_DETECTION_MYSQL_USERNAME', 'root'),
            'password' => env('THREAT_DETECTION_MYSQL_PASSWORD', ''),
            'charset' => 'utf8mb4',
            'collation' => 'utf8mb4_unicode_ci',
            'prefix' => '',
            'strict' => true,
            'engine' => null,
        ]);
    }

    protected function tearDown(): void
    {
        if (env('THREAT_DETECTION_MYSQL') === '1') {
            try {
                Schema::dropIfExists(self::TABLE);
            } catch (\Throwable $e) {
                // The skip path never built it.
            }
        }

        Carbon::setTestNow();
        Cache::flush();

        parent::tearDown();
    }

    /** The table as an earlier version made it, with what MySQL before 8 and MariaDB before 10.10 add to it by themselves. */
    private function asInstalledEarlier(string $zone): void
    {
        DB::statement('ALTER TABLE ' . self::TABLE . ' MODIFY `minute` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
        DB::statement("SET time_zone = '{$zone}'");
    }

    /** A minute with this many requests, and what the scheduler runs when it is over. */
    private function minuteWith(int $requests): void
    {
        $minute = intdiv(now()->getTimestamp(), 60);

        for ($i = 0; $i < $requests; $i++) {
            CounterStoreFactory::resolve()?->hit(TrafficStats::key($minute, 'requests'), 900);
        }

        Carbon::setTestNow(now()->addMinute());

        $this->assertSame(0, Artisan::call('threat-detection:rollup'), Artisan::output());
    }

    /** @return array<string, int> what is stored for each minute */
    private function minutes(): array
    {
        return DB::table(self::TABLE)
            ->where('minute', '>', StatsRollup::TOTALS_MINUTE)
            ->orderBy('minute')
            ->pluck('count', 'minute')
            ->map(fn ($count) => (int) $count)
            ->all();
    }

    private function report(): TrafficReport
    {
        return $this->app->make(TrafficReport::class);
    }

    /** @return array<string, array{0: string}> */
    public static function zones(): array
    {
        return [
            'UTC' => ['+00:00'],
            'ahead of UTC, as in Colombo' => ['+05:30'],
            'as far ahead as every server allows' => ['+13:00'],
            'behind UTC, as in New York' => ['-05:00'],
            'as far behind as there is' => ['-12:00'],
        ];
    }

    #[Test]
    #[DataProvider('zones')]
    public function every_minute_is_saved_and_added_up_whatever_the_servers_time_zone(string $zone): void
    {
        $this->asInstalledEarlier($zone);

        $this->minuteWith(5);
        $this->minuteWith(3);
        $this->minuteWith(4);

        $this->assertSame(['2026-06-01 12:00:00' => 5, '2026-06-01 12:01:00' => 3, '2026-06-01 12:02:00' => 4], $this->minutes());
        $this->assertSame(['requests' => 12], $this->report()->totals());
        $this->assertSame(12, $this->report()->window(60)['requests']);
    }

    /** The same minute again, with more in it: a request that was still running when it was first saved. */
    #[Test]
    public function a_minute_that_is_saved_again_stays_where_it_is(): void
    {
        $this->asInstalledEarlier('+05:30');
        $this->minuteWith(5);

        Cache::forget(StatsRollup::CURSOR_KEY);
        Carbon::setTestNow(now()->subMinute());
        $this->minuteWith(1);

        $this->assertSame(['2026-06-01 12:00:00' => 6], $this->minutes());
        $this->assertSame(['requests' => 6], $this->report()->totals());
    }

    #[Test]
    public function old_minutes_are_removed_and_the_totals_are_not(): void
    {
        $this->asInstalledEarlier('+05:30');
        $this->minuteWith(5);

        Carbon::setTestNow(now()->addDays(40));
        $this->minuteWith(2);

        $this->assertSame(['2026-07-11 12:01:00' => 2], $this->minutes());
        $this->assertSame(['requests' => 7], $this->report()->totals());
    }

    /** Behind UTC the old date could be stored, so there may be totals under it. */
    #[Test]
    public function totals_from_before_are_added_and_not_added_twice(): void
    {
        $this->asInstalledEarlier('-05:00');
        DB::table(self::TABLE)->insert(['minute' => '1970-01-01 00:00:00', 'dimension' => 'requests', 'count' => 100]);

        $this->minuteWith(5);
        $this->minuteWith(3);

        $this->assertSame(['requests' => 108], $this->report()->totals());
    }

    /**
     * A TIMESTAMP is kept in the server's own time zone. Where that has summer time, one
     * hour of UTC a year is a time that does not exist there, and cannot be stored.
     */
    #[Test]
    public function a_new_table_does_not_depend_on_the_servers_time_zone(): void
    {
        $this->assertSame('datetime', Schema::getColumnType(self::TABLE, 'minute'));

        $this->minuteWith(5);
        $this->minuteWith(3);

        $this->assertSame(['requests' => 8], $this->report()->totals());
        $this->assertSame(8, $this->report()->window(60)['requests']);
    }
}
