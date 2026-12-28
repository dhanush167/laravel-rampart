<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Auth\Events\Failed;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * The firewall on the cache Laravel installs with.
 *
 * `CACHE_STORE` defaults to `database`. Every counter was switched off on it, so
 * a site that turned enforcement on had no login lock, no bans and no rate
 * limits, and only a warning in the log to say so. Those count events, not
 * requests, and any store will do for them.
 */
class DefaultCacheCountersTest extends FirewallTestCase
{
    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('cache', function (Blueprint $table) {
            $table->string('key')->primary();
            $table->mediumText('value');
            $table->integer('expiration');
        });

        $this->directory = sys_get_temp_dir() . '/threat-detection-' . bin2hex(random_bytes(6));

        config([
            'cache.stores.database' => ['driver' => 'database', 'connection' => null, 'table' => 'cache'],
            'cache.stores.file' => ['driver' => 'file', 'path' => $this->directory],
            'threat-detection.ddos.threshold' => 1,
        ]);

        Route::middleware('threat-detection.firewall')->post('/login', function (Request $request) {
            event(new Failed('web', null, $request->only('email', 'password')));

            return response('bad credentials', 422);
        });
    }

    protected function tearDown(): void
    {
        if (isset($this->directory)) {
            app('files')->deleteDirectory($this->directory);
        }

        parent::tearDown();
    }

    /** @return array<string, array{0: string}> */
    public static function caches(): array
    {
        return ['database' => ['database'], 'file' => ['file']];
    }

    private function login(): int
    {
        return $this->call('POST', '/login', ['email' => 'ann@example.com', 'password' => 'x'], [], [], ['REMOTE_ADDR' => self::CLIENT])->getStatusCode();
    }

    #[Test]
    #[DataProvider('caches')]
    public function a_login_is_locked_after_too_many_failures(string $cache): void
    {
        config(['cache.default' => $cache]);

        $this->assertSame([422, 422, 422, 422, 422, 429, 429], array_map(fn () => $this->login(), range(1, 7)));

        $this->travel(301)->seconds();
        $this->assertSame(422, $this->login(), 'the lock ends');
    }

    #[Test]
    #[DataProvider('caches')]
    public function an_address_that_keeps_attacking_is_banned_once(string $cache): void
    {
        config(['cache.default' => $cache]);

        foreach (range(1, 5) as $ignored) {
            $this->attack()->assertForbidden();
        }

        $this->clean()->assertForbidden();
        $this->assertSame(1, DB::table('threat_bans')->count());
    }

    #[Test]
    #[DataProvider('caches')]
    public function a_configured_rate_limit_applies(string $cache): void
    {
        config(['cache.default' => $cache, 'threat-detection.limits.policies' => ['p' => ['limit' => 2, 'per' => 60, 'by' => 'ip', 'paths' => ['p']]]]);

        $this->assertSame([200, 200, 429], array_map(fn () => $this->clean()->getStatusCode(), range(1, 3)));
    }

    /** One write per request for the flood check would be a query on every page of the site. */
    #[Test]
    public function a_clean_request_still_counts_nothing(): void
    {
        config(['cache.default' => 'database']);

        $this->clean()->assertOk();
        $this->clean()->assertOk();

        $this->assertSame([], DB::table('cache')->where('key', 'like', '%threat-detection:counter:%')->pluck('key')->all());
        $this->assertSame([], $this->rows(), 'the flood check is off, not on with a threshold of one');
    }

    /** A counter that cannot be read costs the count, never the scan. */
    #[Test]
    public function an_attack_on_the_login_is_still_refused_when_the_counters_are_down(): void
    {
        config(['cache.default' => 'database', 'threat-detection.limits.auth.paths' => ['p']]);
        Schema::drop('cache');
        Cache::shouldReceive('has')->andReturnFalse(); // the pause switch, which would otherwise pause enforcement
        Cache::shouldReceive('get', 'add', 'put', 'forget', 'forever', 'remember', 'increment')->andThrow(new \RuntimeException('no such table: cache'));
        Log::spy();

        $this->call('POST', '/p', ['email' => 'a@example.com', 'q' => self::UNION], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertForbidden();

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'could not check the limits'))->once();
    }

    #[Test]
    public function the_doctor_says_what_works_and_what_does_not(): void
    {
        config(['cache.default' => 'database']);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('too slow to count every request in')
            ->expectsOutputToContain('they are counted in cache:database')
            ->doesntExpectOutputToContain('rate limits, login protection and scanner detection count nothing');
    }
}
