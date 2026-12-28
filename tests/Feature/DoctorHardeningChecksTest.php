<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\TestCase;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

/**
 * What `doctor` says about the things a firewall depends on and cannot see
 * from inside a request: indexes, the Cloudflare list, the application's CSRF
 * and session posture.
 */
class DoctorHardeningChecksTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'threat-detection.enabled' => true,
            'threat-detection.enabled_environments' => null,
            'threat-detection.custom_patterns' => [],
            'threat-detection.dashboard.enabled' => false,
            'threat-detection.api.enabled' => true,
            'threat-detection.api.middleware' => ['api', 'auth'],
            'trustedproxy.proxies' => null,
            'cache.default' => 'array',
        ]);

        Route::middleware('threat-detect')->get('/doctor-probe', fn () => 'OK');
    }

    protected function tearDown(): void
    {
        VerifyCsrfToken::flushState();

        parent::tearDown();
    }

    // ── indexes ───────────────────────────────────────────────────────────

    #[Test]
    public function missing_time_window_indexes_are_reported(): void
    {
        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('has no index on')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_index_migration_adds_them_and_is_safe_to_run_twice(): void
    {
        $migration = require __DIR__ . '/../../database/migrations/add_indexes_to_threat_logs_table.php.stub';

        $migration->up();
        $migration->up();

        $this->assertTrue(Schema::hasIndex('threat_logs', ['created_at']));
        $this->assertTrue(Schema::hasIndex('threat_logs', ['ip_address', 'created_at']));
        $this->assertTrue(Schema::hasIndex('threat_logs', ['threat_level', 'created_at']));

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('time-window indexes')
            ->doesntExpectOutputToContain('has no index on')
            ->assertExitCode(0);

        $migration->down();

        $this->assertFalse(Schema::hasIndex('threat_logs', ['created_at']));
    }

    #[Test]
    public function the_index_migration_does_nothing_when_the_table_is_absent(): void
    {
        Schema::drop('threat_logs');

        $migration = require __DIR__ . '/../../database/migrations/add_indexes_to_threat_logs_table.php.stub';
        $migration->up();
        $migration->down();

        $this->assertFalse(Schema::hasTable('threat_logs'));
    }

    // ── cloudflare ────────────────────────────────────────────────────────

    #[Test]
    public function the_bundled_cloudflare_list_is_reported_when_it_is_old(): void
    {
        config(['threat-detection.proxy.cloudflare.enabled' => true]);
        $this->travelTo(now()->addDays(400));

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('bundled Cloudflare IP list is')
            ->assertExitCode(0);
    }

    #[Test]
    public function a_current_cloudflare_list_passes_and_the_check_is_silent_when_disabled(): void
    {
        config(['threat-detection.proxy.cloudflare.enabled' => true]);
        $this->artisan('threat-detection:doctor')->expectsOutputToContain('Cloudflare IP list is current');

        config(['threat-detection.proxy.cloudflare.enabled' => false]);

        $this->artisan('threat-detection:doctor')->doesntExpectOutputToContain('Cloudflare IP list');
    }

    #[Test]
    public function believing_cloudflare_without_a_zone_secret_is_reported(): void
    {
        config(['threat-detection.proxy.cloudflare.enabled' => true]);
        $this->artisan('threat-detection:doctor')->expectsOutputToContain('believed from any Cloudflare address');

        config(['threat-detection.proxy.cloudflare.secret' => 'a-long-random-value']);
        $this->artisan('threat-detection:doctor')->doesntExpectOutputToContain('believed from any Cloudflare address');
    }

    #[Test]
    public function syncing_bans_to_cloudflare_without_reading_the_visitors_address_is_reported(): void
    {
        config(['threat-detection.edge.cloudflare.sync' => true]);

        $this->artisan('threat-detection:doctor')->expectsOutputToContain('THREAT_DETECTION_CLOUDFLARE is not');
    }

    // ── skip_paths ────────────────────────────────────────────────────────

    #[Test]
    public function a_skipped_path_that_accepts_input_is_reported(): void
    {
        Route::post('/livewire/update', fn () => 'ok');
        Route::get('/assets/app.js', fn () => 'ok');
        Route::post('/telescope/telescope-api/requests', fn () => 'ok');

        config(['threat-detection.skip_paths' => ['assets/*', 'telescope/*']]);
        $this->artisan('threat-detection:doctor')->doesntExpectOutputToContain('skip_paths covers');

        // As in a configuration published before livewire/* was taken out.
        config(['threat-detection.skip_paths' => ['assets/*', 'telescope/*', 'livewire/*']]);
        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('/livewire/update (livewire/*)')
            ->assertExitCode(0);
    }

    // ── csrf ──────────────────────────────────────────────────────────────

    #[Test]
    public function a_session_route_that_changes_state_without_csrf_protection_is_reported(): void
    {
        Route::middleware([StartSession::class])->post('/orders', fn () => 'ok');

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('change state without CSRF protection: POST /orders')
            ->assertExitCode(0);
    }

    #[Test]
    public function a_session_route_with_the_csrf_middleware_is_not_reported(): void
    {
        Route::middleware([StartSession::class, VerifyCsrfToken::class])->post('/orders', fn () => 'ok');

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('change state without CSRF protection');
    }

    #[Test]
    public function a_stateless_route_is_not_a_csrf_target(): void
    {
        Route::post('/webhook', fn () => 'ok');

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('change state without CSRF protection');
    }

    #[Test]
    public function a_wildcard_csrf_exclusion_is_reported_and_a_specific_one_is_not(): void
    {
        VerifyCsrfToken::except(['stripe/webhook']);

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('CSRF verification is switched off');

        VerifyCsrfToken::except(['*']);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('CSRF verification is switched off for *')
            ->assertExitCode(0);
    }

    // ── session cookie ────────────────────────────────────────────────────

    #[Test]
    public function an_insecure_session_cookie_is_reported_in_production_only(): void
    {
        config(['session.driver' => 'file', 'session.secure' => false, 'session.http_only' => false, 'session.same_site' => null]);

        $this->artisan('threat-detection:doctor')->doesntExpectOutputToContain('Session cookie:');

        $this->app['env'] = 'production';

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain("Session cookie: secure is not true (the cookie is sent over http); http_only is false (scripts can read it); same_site is 'null'")
            ->assertExitCode(0);
    }

    #[Test]
    public function a_hardened_session_cookie_passes(): void
    {
        $this->app['env'] = 'production';
        config(['session.driver' => 'file', 'session.secure' => true, 'session.http_only' => true, 'session.same_site' => 'lax']);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Session cookie is secure, http-only and same-site')
            ->assertExitCode(0);
    }

    // ── the migration is offered for publishing ───────────────────────────

    #[Test]
    public function the_index_migration_is_part_of_the_published_set(): void
    {
        $provider = new class($this->app) extends ThreatDetectionServiceProvider
        {
            /** @return array<string, string> */
            public function map(): array
            {
                return $this->migrationsToPublish();
            }
        };

        $this->assertContains(
            realpath(__DIR__ . '/../../database/migrations/add_indexes_to_threat_logs_table.php.stub'),
            array_map('realpath', array_keys($provider->map()))
        );
    }
}
