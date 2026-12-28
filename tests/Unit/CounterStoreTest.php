<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Counters\ApcuCounterStore;
use Dhanush167\ThreatDetection\Counters\ApcuSwitch;
use Dhanush167\ThreatDetection\Counters\CacheCounterStore;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Detection\DdosMonitor;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

require_once __DIR__ . '/../Support/apcu_fake.php';

class CounterStoreTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['cache.default' => 'array']);
        Cache::flush();
    }

    #[Test]
    public function the_cache_store_counts_and_peeks_without_changing_the_count(): void
    {
        $store = new CacheCounterStore('array');

        $this->assertSame(0, $store->get('a'));
        $this->assertSame(1, $store->hit('a', 60));
        $this->assertSame(2, $store->hit('a', 60));
        $this->assertSame(2, $store->get('a'));
        $this->assertSame(2, $store->get('a'));
    }

    #[Test]
    public function counters_are_namespaced_so_they_cannot_collide_with_application_keys(): void
    {
        (new CacheCounterStore('array'))->hit('ddos:203.0.113.9', 60);

        $this->assertFalse(Cache::has('ddos:203.0.113.9'));
        $this->assertTrue(Cache::has('threat-detection:counter:ddos:203.0.113.9'));
    }

    #[Test]
    public function a_counter_can_be_forgotten_so_the_next_hit_starts_over(): void
    {
        $store = new CacheCounterStore('array');

        $store->hit('k', 60);
        $store->hit('k', 60);
        $store->forget('k');
        $store->forget('never-existed');

        $this->assertSame(0, $store->get('k'));
        $this->assertSame(1, $store->hit('k', 60));
    }

    /** @return array<string, array{0: string, 1: string|null}> */
    public static function drivers(): array
    {
        return [
            'array is counted' => ['array', 'cache:array'],
            'file is not' => ['file', null],
            'database is not' => ['database', null],
            'null is not' => ['null', null],
        ];
    }

    #[Test]
    #[DataProvider('drivers')]
    public function auto_chooses_the_cache_only_when_it_is_atomic(string $driver, ?string $expected): void
    {
        config(['cache.default' => $driver]);

        $this->assertSame($expected, CounterStoreFactory::resolve()?->name());
    }

    /** @return array<string, array{0: string, 1: string, 2: string|null}> */
    public static function eventBackends(): array
    {
        return [
            'auto uses the database cache' => ['auto', 'database', 'cache:database'],
            'auto uses the file cache' => ['auto', 'file', 'cache:file'],
            'auto uses an atomic cache for both' => ['auto', 'array', 'cache:array'],
            'there is nothing to use without a cache' => ['auto', 'null', null],
            'none means none' => ['none', 'database', null],
            'apcu means APCu or nothing' => ['apcu', 'database', null],
        ];
    }

    /** Bans, login locks and limits are few enough to count anywhere; Laravel's default cache is `database`. */
    #[Test]
    #[DataProvider('eventBackends')]
    public function what_is_not_counted_on_every_request_is_counted_in_any_cache(string $mode, string $driver, ?string $expected): void
    {
        config(['cache.default' => $driver, 'threat-detection.counters.driver' => $mode]);

        $this->assertSame($expected, CounterStoreFactory::resolveForEvents()?->name());
    }

    /** Redis and the file store re-create an expired counter without an expiry, which would lock a customer out for good. */
    #[Test]
    public function a_counter_that_expires_between_two_operations_starts_a_new_window_that_ends(): void
    {
        Cache::shouldReceive('add')->once()->andReturnFalse();
        Cache::shouldReceive('increment')->once()->andReturn(1);
        Cache::shouldReceive('put')->once()->withArgs(fn ($key, $value, $until) => $value === 1 && abs($until->diffInSeconds(now()->addSeconds(300))) < 5);

        $this->assertSame(1, (new CacheCounterStore('redis'))->hit('alock:x', 300));
    }

    #[Test]
    public function the_driver_is_read_from_the_store_definition_not_its_name(): void
    {
        config([
            'cache.stores.sessions_cache' => ['driver' => 'file', 'path' => sys_get_temp_dir()],
            'cache.default' => 'sessions_cache',
        ]);

        $this->assertSame('file', CounterStoreFactory::cacheDriver());

        $this->assertNull(CounterStoreFactory::resolve());
    }

    #[Test]
    public function an_operator_can_force_the_cache_store_or_turn_counting_off(): void
    {
        config(['cache.default' => 'file']);

        config(['threat-detection.counters.driver' => 'cache']);
        $this->assertSame('cache:file', CounterStoreFactory::resolve()?->name());

        config(['threat-detection.counters.driver' => 'none']);
        $this->assertNull(CounterStoreFactory::resolve());
        $this->assertSame('counters.driver is set to none', CounterStoreFactory::unavailableReason());

        config(['threat-detection.counters.driver' => 'bogus']);
        $this->assertSame('auto', CounterStoreFactory::mode());
    }

    #[Test]
    public function apcu_is_refused_when_it_is_not_loaded(): void
    {
        config(['threat-detection.counters.driver' => 'apcu']);

        $this->assertNull(CounterStoreFactory::resolve());
        $this->assertStringContainsString('APCu', (string) CounterStoreFactory::unavailableReason());
    }

    #[Test]
    public function apcu_counts_everything_when_the_cache_cannot(): void
    {
        ApcuSwitch::$on = true;

        if (!ApcuCounterStore::available()) {
            $this->markTestSkipped('Needs the APCu extension with apc.enable_cli=1.');
        }

        foreach (['file', 'database', 'null'] as $driver) {
            config(['cache.default' => $driver]);

            $this->assertSame('apcu', CounterStoreFactory::resolve()?->name(), $driver);
            $this->assertSame('apcu', CounterStoreFactory::resolveForEvents()?->name(), $driver);
            $this->assertNull(CounterStoreFactory::unavailableReason(), $driver);
        }

        config(['cache.default' => 'array']);
        $this->assertSame('cache:array', CounterStoreFactory::resolve()?->name());
    }

    #[Test]
    public function apcu_store_counts_peeks_and_restarts_an_expired_window(): void
    {
        // Real APCu where it is enabled for the CLI; the in-memory stand-in otherwise.
        $store = new ApcuCounterStore;
        $key = 'test:' . bin2hex(random_bytes(4));

        $this->assertSame(1, $store->hit($key, 60));
        $this->assertSame(2, $store->hit($key, 60));
        $this->assertSame(2, $store->get($key));
        $this->assertSame(2, $store->get($key));
        $this->assertSame(0, $store->get($key . ':other'));

        $store->forget($key);
        $this->assertSame(0, $store->get($key));
    }

    #[Test]
    public function the_flood_counter_aggregates_an_ipv6_network(): void
    {
        config(['threat-detection.ddos.threshold' => 2, 'threat-detection.ddos.window' => 60]);
        DdosMonitor::flushCaches();

        $monitor = new DdosMonitor;

        // Three different addresses in one /64: a client rotating through its own prefix.
        $this->assertFalse($monitor->record('2001:db8:1:2::1'));
        $this->assertFalse($monitor->record('2001:db8:1:2::2'));
        $this->assertTrue($monitor->record('2001:db8:1:2:ffff::3'));

        // A different /64 starts its own count.
        $this->assertFalse($monitor->record('2001:db8:1:3::1'));
        $this->assertSame(3, $monitor->requestCount('2001:db8:1:2::99'));
    }
}
