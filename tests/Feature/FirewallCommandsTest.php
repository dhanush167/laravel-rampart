<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

class FirewallCommandsTest extends FirewallTestCase
{
    protected function tearDown(): void
    {
        TrustProxies::flushState();

        parent::tearDown();
    }

    // ── ban ───────────────────────────────────────────────────────────────

    #[Test]
    public function it_bans_an_address_for_a_while(): void
    {
        Event::fake([IpBanned::class]);

        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--for' => '2h', '--reason' => 'scraper'])
            ->expectsOutputToContain('Banned 198.51.100.9 until')
            ->assertExitCode(0);

        $row = DB::table('threat_bans')->first();

        $this->assertSame('manual', $row->source);
        $this->assertSame('scraper', $row->reason);
        $this->assertSame('cli', $row->created_by);
        $this->assertEqualsWithDelta(7200, Carbon::parse($row->expires_at)->diffInSeconds(now(), true), 5);
        Event::assertDispatched(IpBanned::class);

        $this->clean('/p', '198.51.100.9')->assertForbidden();
    }

    #[Test]
    public function it_bans_for_ever_only_when_asked_to(): void
    {
        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--permanent' => true])
            ->expectsOutputToContain('with no end')
            ->assertExitCode(0);

        $this->assertNull(DB::table('threat_bans')->value('expires_at'));
    }

    #[Test]
    public function forgetting_to_say_how_long_is_an_error_not_a_permanent_ban(): void
    {
        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9'])
            ->expectsOutputToContain('Say how long')
            ->assertExitCode(1);

        $this->assertSame(0, DB::table('threat_bans')->count());
    }

    #[Test]
    public function it_refuses_contradictory_unreadable_and_past_durations(): void
    {
        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--for' => '1h', '--permanent' => true])->expectsOutputToContain('Choose one')->assertExitCode(1);
        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--for' => 'soon'])->expectsOutputToContain('--for takes')->assertExitCode(1);
        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--for' => '2001-01-01'])->expectsOutputToContain('--for takes')->assertExitCode(1);

        $this->assertSame(0, DB::table('threat_bans')->count());
    }

    #[Test]
    public function it_refuses_an_address_that_is_not_one_and_a_range_that_is_a_mistake(): void
    {
        $this->artisan('threat-detection:ban', ['address' => 'banana', '--for' => '1h'])->expectsOutputToContain('is not an IP address')->assertExitCode(1);
        $this->artisan('threat-detection:ban', ['address' => '0.0.0.0/0', '--for' => '1h'])->expectsOutputToContain('too wide')->assertExitCode(1);

        $this->assertSame(0, DB::table('threat_bans')->count());
    }

    #[Test]
    public function it_warns_when_the_ban_could_not_work_or_would_take_out_a_proxy(): void
    {
        config(['threat-detection.whitelisted_ips' => ['198.51.100.9']]);

        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--for' => '1h'])
            ->expectsOutputToContain('whitelisted or bypassed')
            ->assertExitCode(0);

        $this->artisan('threat-detection:ban', ['address' => '104.16.0.1', '--for' => '1h'])
            ->expectsOutputToContain('Cloudflare edge address')
            ->assertExitCode(0);

        $this->artisan('threat-detection:ban', ['address' => '10.0.0.5', '--for' => '1h'])
            ->expectsOutputToContain('private or reserved')
            ->assertExitCode(0);
    }

    #[Test]
    public function it_says_to_migrate_when_there_is_no_table(): void
    {
        DB::statement('drop table threat_bans');

        $this->artisan('threat-detection:ban', ['address' => '198.51.100.9', '--for' => '1h'])
            ->expectsOutputToContain('migrate')
            ->assertExitCode(1);
    }

    // ── unban ─────────────────────────────────────────────────────────────

    #[Test]
    public function it_lifts_a_ban(): void
    {
        app(BanStore::class)->ban('198.51.100.9', now()->addHour(), 'x', 'manual');

        $this->artisan('threat-detection:unban', ['address' => '198.51.100.9'])->expectsOutputToContain('Lifted 1 ban')->assertExitCode(0);

        $this->clean('/p', '198.51.100.9')->assertOk();
    }

    #[Test]
    public function lifting_a_ban_that_does_not_exist_is_said_plainly(): void
    {
        $this->artisan('threat-detection:unban', ['address' => '198.51.100.9'])->expectsOutputToContain('No active ban')->assertExitCode(1);
        $this->artisan('threat-detection:unban', ['address' => 'banana'])->expectsOutputToContain('is not an IP address')->assertExitCode(1);
    }

    #[Test]
    public function a_range_is_lifted_by_the_range_it_was_banned_as(): void
    {
        app(BanStore::class)->ban('198.51.100.0/24', now()->addHour(), 'x', 'manual');

        $this->artisan('threat-detection:unban', ['address' => '198.51.100.7'])->assertExitCode(1);
        $this->artisan('threat-detection:unban', ['address' => '198.51.100.0/24'])->assertExitCode(0);
    }

    // ── bans ──────────────────────────────────────────────────────────────

    #[Test]
    public function it_lists_the_bans_in_force_with_how_many_requests_each_refused(): void
    {
        $this->artisan('threat-detection:bans')->expectsOutputToContain('No bans in force')->assertExitCode(0);

        app(BanStore::class)->ban('198.51.100.9', now()->addHour(), 'scraper', 'manual');
        $this->clean('/p', '198.51.100.9')->assertForbidden();
        $this->clean('/p', '198.51.100.9')->assertForbidden();

        Artisan::call('threat-detection:bans', ['--json' => true]);
        $rows = json_decode(Artisan::output(), true);

        $this->assertCount(1, $rows);
        $this->assertSame('198.51.100.9', $rows[0]['address']);
        $this->assertSame(2, $rows[0]['refused']);
        $this->assertSame('scraper', $rows[0]['reason']);
    }

    #[Test]
    public function ended_bans_are_listed_only_on_request(): void
    {
        app(BanStore::class)->ban('198.51.100.9', now()->addHour(), 'x', 'manual');
        app(BanStore::class)->unban('198.51.100.9');

        $this->artisan('threat-detection:bans')->expectsOutputToContain('No bans in force')->assertExitCode(0);
        $this->artisan('threat-detection:bans', ['--all' => true])->expectsOutputToContain('198.51.100.9')->assertExitCode(0);
    }

    // ── enforcement (the emergency stop) ──────────────────────────────────

    #[Test]
    public function it_pauses_and_resumes_enforcement(): void
    {
        $this->artisan('threat-detection:enforcement', ['action' => 'pause'])->expectsOutputToContain('paused until you resume')->assertExitCode(0);
        $this->attack()->assertOk();

        $this->artisan('threat-detection:enforcement', ['action' => 'status'])->expectsOutputToContain('Enforcement is paused')->assertExitCode(0);

        $this->artisan('threat-detection:enforcement', ['action' => 'resume'])->expectsOutputToContain('resumed')->assertExitCode(0);
        Cache::flush();
        $this->attack('/p', '203.0.113.71')->assertForbidden();
    }

    #[Test]
    public function a_pause_can_be_given_a_length(): void
    {
        $this->artisan('threat-detection:enforcement', ['action' => 'pause', '--for' => '30m'])->expectsOutputToContain('paused until')->assertExitCode(0);

        $this->assertTrue(app(EnforcementState::class)->isPaused());

        $this->travel(31)->minutes();

        $this->assertFalse(app(EnforcementState::class)->isPaused());
    }

    #[Test]
    public function the_status_says_what_the_firewall_is_doing_right_now(): void
    {
        $this->artisan('threat-detection:enforcement')
            ->expectsOutputToContain('Configured mode   enforce')
            ->assertExitCode(0);

        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->artisan('threat-detection:enforcement', ['action' => 'status'])
            ->expectsOutputToContain('Right now         monitor')
            ->assertExitCode(0);
    }

    #[Test]
    public function an_unknown_action_and_an_unreadable_length_are_errors(): void
    {
        $this->artisan('threat-detection:enforcement', ['action' => 'explode'])->expectsOutputToContain('status, pause or resume')->assertExitCode(1);
        $this->artisan('threat-detection:enforcement', ['action' => 'pause', '--for' => 'a while'])->expectsOutputToContain('--for takes')->assertExitCode(1);
        $this->assertFalse(app(EnforcementState::class)->isPaused());
    }

    // ── doctor ────────────────────────────────────────────────────────────

    private function registerGlobally(string ...$classes): void
    {
        $kernel = $this->app->make(Kernel::class);

        foreach ($classes as $class) {
            $kernel->pushMiddleware($class);
        }
    }

    #[Test]
    public function the_doctor_is_calm_in_monitor_mode(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->artisan('threat-detection:doctor')->expectsOutputToContain('monitor mode: attacks are recorded and none is refused')->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_fails_when_enforce_is_set_but_nothing_would_refuse(): void
    {
        $this->registerGlobally(ThreatDetectionMiddleware::class);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('NOTHING IS BEING REFUSED')
            ->assertExitCode(1);
    }

    #[Test]
    public function the_doctor_accepts_a_correctly_registered_firewall(): void
    {
        $this->registerGlobally(FirewallMiddleware::class);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Firewall is enforcing')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_warns_about_both_middlewares_a_pause_proxies_counters_and_the_table(): void
    {
        $this->registerGlobally(FirewallMiddleware::class, ThreatDetectionMiddleware::class);
        app(EnforcementState::class)->pause();
        TrustProxies::at('*');
        config(['threat-detection.counters.driver' => 'none']);
        DB::statement('drop table threat_bans');

        Artisan::call('threat-detection:doctor');
        $output = Artisan::output();

        foreach (['Both FirewallMiddleware and ThreatDetectionMiddleware', 'Enforcement is PAUSED', 'TrustProxies is *', 'No counter backend', 'no threat_bans table'] as $expected) {
            $this->assertStringContainsString($expected, $output);
        }
    }

    #[Test]
    public function the_doctor_warns_when_the_firewall_runs_before_trustproxies(): void
    {
        $kernel = $this->app->make(Kernel::class);
        $kernel->prependMiddleware(FirewallMiddleware::class);
        $kernel->pushMiddleware(TrustProxies::class);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('runs before TrustProxies')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_is_quiet_about_order_when_it_comes_after_trustproxies(): void
    {
        $kernel = $this->app->make(Kernel::class);
        $kernel->pushMiddleware(TrustProxies::class);
        $kernel->pushMiddleware(FirewallMiddleware::class);

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('runs before TrustProxies')
            ->assertExitCode(0);
    }

    // ── purge ─────────────────────────────────────────────────────────────

    /** @return array{old: int, recent: int, active: int} */
    private function seedBans(): array
    {
        $row = fn (string $address, ?string $expires, string $created) => DB::table('threat_bans')->insertGetId([
            'address' => $address, 'source' => 'auto', 'expires_at' => $expires, 'created_at' => $created, 'updated_at' => $created,
        ]);

        return [
            'old' => $row('198.51.100.1', now()->subDays(60)->toDateTimeString(), now()->subDays(61)->toDateTimeString()),
            'recent' => $row('198.51.100.2', now()->subDays(2)->toDateTimeString(), now()->subDays(3)->toDateTimeString()),
            'active' => $row('198.51.100.3', now()->addDays(2)->toDateTimeString(), now()->subDays(90)->toDateTimeString()),
        ];
    }

    #[Test]
    public function purge_forgets_old_ended_bans_and_never_touches_one_in_force(): void
    {
        $ids = $this->seedBans();
        DB::table('threat_bans')->insert(['address' => '198.51.100.4', 'source' => 'manual', 'expires_at' => null, 'created_at' => now()->subYear(), 'updated_at' => now()->subYear()]);

        // No old log rows: the branch that has nothing else to delete.
        $this->artisan('threat-detection:purge', ['--days' => 30])->expectsOutputToContain('Removed 1 ended ban')->assertExitCode(0);

        $left = DB::table('threat_bans')->pluck('address')->all();

        $this->assertNotContains('198.51.100.1', $left, 'an ended ban older than the cutoff was kept');
        $this->assertContains('198.51.100.2', $left, 'a recent ended ban is history the next ban depends on');
        $this->assertContains('198.51.100.3', $left, 'a ban in force was deleted');
        $this->assertContains('198.51.100.4', $left, 'a permanent ban was deleted');
        $this->assertNotNull($ids);
    }

    #[Test]
    public function purge_forgets_old_ended_bans_in_the_branch_that_deletes_log_rows_too(): void
    {
        $this->seedBans();
        DB::table('threat_logs')->insert(['ip_address' => '198.51.100.1', 'url' => 'http://x/', 'type' => '[middleware] X', 'threat_level' => 'low', 'created_at' => now()->subDays(60), 'updated_at' => now()->subDays(60)]);

        $this->artisan('threat-detection:purge', ['--days' => 30])
            ->expectsConfirmation('Are you sure you want to proceed?', 'yes')
            ->expectsOutputToContain('Removed 1 ended ban')
            ->assertExitCode(0);

        $this->assertNotContains('198.51.100.1', DB::table('threat_bans')->pluck('address')->all());
    }

    #[Test]
    public function purge_without_a_ban_table_is_unchanged(): void
    {
        DB::statement('drop table threat_bans');

        $this->artisan('threat-detection:purge', ['--days' => 30])->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_notices_a_mode_that_is_not_one(): void
    {
        config(['threat-detection.firewall.mode' => 'enforcing']);

        $this->artisan('threat-detection:doctor')->expectsOutputToContain("'enforcing', which is not off, monitor or enforce")->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_says_when_the_firewall_is_off(): void
    {
        config(['threat-detection.firewall.mode' => 'off']);

        $this->artisan('threat-detection:doctor')->expectsOutputToContain('The firewall is off')->assertExitCode(0);
    }

    #[Test]
    public function the_bans_migration_is_published_and_safe_to_run_twice(): void
    {
        $migration = require __DIR__ . '/../../database/migrations/create_threat_bans_table.php.stub';

        $migration->up();
        $this->assertTrue(Schema::hasTable('threat_bans'));

        $migration->down();
        $this->assertFalse(Schema::hasTable('threat_bans'));

        $provider = new class($this->app) extends ThreatDetectionServiceProvider
        {
            /** @return array<string, string> */
            public function map(): array
            {
                return $this->migrationsToPublish();
            }
        };

        $this->assertContains('create_threat_bans_table.php.stub', array_map('basename', array_keys($provider->map())));
    }
}
