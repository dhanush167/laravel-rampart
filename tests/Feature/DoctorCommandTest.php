<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Routing\RouteCollection;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

/**
 * The doctor exists because every failure it checks for was observed on a real
 * application and none of them surfaced as an error a user would notice — the
 * dashboard simply stayed empty, which reads as "no attacks" rather than
 * "nothing is being recorded".
 */
class DoctorCommandTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config([
            'threat-detection.enabled' => true,
            'threat-detection.enabled_environments' => null,
            'threat-detection.custom_patterns' => [],
            'threat-detection.dashboard.enabled' => false,
            'threat-detection.api.enabled' => true,
            'threat-detection.api.middleware' => ['api', 'auth'],
            'cache.default' => 'array',
        ]);

        // The middleware check looks for a route or group carrying it.
        Route::middleware('threat-detect')->get('/doctor-probe', fn () => 'OK');
    }

    private function healthySchema(): void
    {
        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();
    }

    // ── healthy install ─────────────────────────────────────────────────────

    /**
     * Asserts no *failures* rather than a literal "All checks passed", because
     * some checks are properties of the environment the suite happens to run
     * in (the cache driver, whether a published config exists), and a warning
     * about one of those is not a broken install.
     */
    #[Test]
    public function a_healthy_install_reports_no_failures(): void
    {
        $this->healthySchema();

        $this->artisan('threat-detection:doctor')->assertExitCode(0);
    }

    // ── where the middleware is registered ──────────────────────────────────

    private const NOT_GLOBAL = 'is not global, so probes for paths no route serves are not recorded';

    /** Route-level middleware never runs for a path nothing serves, so /.env is missed. */
    #[Test]
    public function middleware_that_is_not_global_is_reported(): void
    {
        $this->healthySchema();

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain(self::NOT_GLOBAL)
            ->assertExitCode(0);
    }

    #[Test]
    public function global_middleware_is_not_reported(): void
    {
        $this->healthySchema();
        $this->app->make(Kernel::class)->pushMiddleware(ThreatDetectionMiddleware::class);

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain(self::NOT_GLOBAL)
            ->assertExitCode(0);
    }

    /** A fallback answers every path, so the middleware on it sees the probes. */
    #[Test]
    public function a_fallback_route_carrying_the_middleware_is_not_reported(): void
    {
        $this->healthySchema();
        Route::fallback(fn () => response('not found', 404))->middleware('threat-detect');

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain(self::NOT_GLOBAL)
            ->assertExitCode(0);
    }

    #[Test]
    public function middleware_that_is_applied_nowhere_fails_and_says_how_to_fix_it(): void
    {
        $this->healthySchema();
        $this->app->make('router')->setRoutes(new RouteCollection);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('The detection middleware is not applied to any route')
            ->expectsOutputToContain('$middleware->append(')
            ->assertExitCode(1);
    }

    // ── the failure that discarded 100% of detections on a live app ─────────

    #[Test]
    public function a_table_missing_confidence_columns_fails_loudly(): void
    {
        Schema::create('threat_logs', function (Blueprint $table) {
            // The pre-v1.2.0 shape, as found on a live Laravel 10 app.
            $table->id();
            $table->string('ip_address');
            $table->text('url');
            $table->text('user_agent')->nullable();
            $table->text('type');
            $table->text('payload')->nullable();
            $table->string('threat_level')->default('medium');
            $table->string('action_taken')->default('logged');
            $table->unsignedBigInteger('user_id')->nullable();
            $table->timestamps();
        });
        $this->createExclusionRulesTable();

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('EVERY threat is being discarded')
            ->assertExitCode(1);
    }

    #[Test]
    public function a_missing_table_fails(): void
    {
        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('does not exist')
            ->assertExitCode(1);
    }

    // ── the drift that resurrected a fixed false positive ───────────────────

    #[Test]
    public function a_custom_pattern_shadowing_a_built_in_is_reported(): void
    {
        $this->healthySchema();

        // The real case: a config published before v1.3.1 keeps its own copy of
        // Localhost SSRF, without the (?<!\d) guard, so Chrome/120.0.0.0 in a
        // user-agent is logged as SSRF on nearly every request.
        config(['threat-detection.custom_patterns' => [
            '/(localhost|127\.0\.0\.1|0\.0\.0\.0)/i' => 'Localhost SSRF',
        ]]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('shadow a built-in: Localhost SSRF')
            ->assertExitCode(0);   // a warning, not a failure
    }

    #[Test]
    public function an_identical_custom_pattern_is_not_reported_as_shadowing(): void
    {
        $this->healthySchema();

        $service = app(ThreatDetectionService::class);
        $regex = array_search('Localhost SSRF', $service->getDefaultThreatPatterns(), true);

        config(['threat-detection.custom_patterns' => [$regex => 'Localhost SSRF']]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('No custom pattern shadows a built-in')
            ->assertExitCode(0);
    }

    // ── wiring ──────────────────────────────────────────────────────────────

    #[Test]
    public function detection_disabled_is_reported_as_a_failure(): void
    {
        $this->healthySchema();
        config(['threat-detection.enabled' => false]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Detection is disabled')
            ->assertExitCode(1);
    }

    #[Test]
    public function an_excluded_environment_is_reported_as_a_failure(): void
    {
        $this->healthySchema();
        config(['threat-detection.enabled_environments' => ['production']]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Detection is off in this environment')
            ->assertExitCode(1);
    }

    // ── exposure ────────────────────────────────────────────────────────────

    #[Test]
    public function an_enabled_dashboard_with_the_default_gates_is_reported(): void
    {
        $this->healthySchema();
        config(['threat-detection.dashboard.enabled' => true]);

        // TestCase replaced the package's gates with allow-all ones; put the
        // package's own back, as an application that defined none would have.
        foreach ($this->app->make('threat-detection.default-gates') as $ability => $callback) {
            Gate::define($ability, $callback);
        }

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Gate(s) not defined')
            ->assertExitCode(0);   // a warning: safe, but nobody can open it in production
    }

    #[Test]
    public function gates_the_application_defined_are_not_reported(): void
    {
        $this->healthySchema();
        config(['threat-detection.dashboard.enabled' => true]);

        // TestCase has already replaced both defaults with its own gates.
        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('Gate(s) not defined')
            ->expectsOutputToContain('decided by your own gates')
            ->assertExitCode(0);
    }

    #[Test]
    public function nothing_is_reported_when_the_dashboard_and_api_are_off(): void
    {
        $this->healthySchema();
        config(['threat-detection.dashboard.enabled' => false, 'threat-detection.api.enabled' => false]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('nothing is exposed')
            ->assertExitCode(0);
    }

    #[Test]
    public function an_api_with_nothing_that_identifies_the_caller_is_reported(): void
    {
        $this->healthySchema();
        config(['threat-detection.api.enabled' => true, 'threat-detection.api.middleware' => ['api']]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('nothing that identifies the caller')
            ->assertExitCode(0);
    }

    #[Test]
    public function an_api_behind_an_auth_middleware_is_not_reported(): void
    {
        $this->healthySchema();
        config(['threat-detection.api.enabled' => true, 'threat-detection.api.middleware' => ['api', 'auth:sanctum']]);

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('nothing that identifies the caller');
    }

    #[Test]
    public function a_cache_driver_without_atomic_increment_is_reported(): void
    {
        $this->healthySchema();
        config(['cache.default' => 'file']);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('DDoS detection is off')
            ->assertExitCode(0);
    }
}
