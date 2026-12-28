<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;

/**
 * Who may open the dashboard and call the API.
 *
 * Both surfaces serve the attack log: which paths were probed, from which IPs,
 * with which payloads, and a CSV of the lot. An endpoint that escapes the check
 * discloses the application's whole security posture to anyone, so every route
 * is enumerated from the router rather than listed by hand — an endpoint added
 * later is covered without editing this file.
 *
 * Uses the package's real default gates (no allow-all override).
 */
class GateAuthorizationTest extends TestCase
{
    protected bool $allowAllGates = false;

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        // Routes are registered at boot, so both surfaces must be on before it.
        $app['config']->set('threat-detection.dashboard.enabled', true);
        $app['config']->set('threat-detection.api.enabled', true);
        $app['config']->set('threat-detection.enabled', false);
        $app['config']->set('app.key', 'base64:' . base64_encode(random_bytes(32)));
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();
        config(['cache.default' => 'array']);

        DB::table('threat_logs')->insert([
            'ip_address' => '203.0.113.9', 'url' => 'https://example.com/x', 'user_agent' => 'UA',
            'type' => '[middleware] XSS Script Tag', 'payload' => 'x', 'threat_level' => 'high',
            'confidence_score' => 90, 'confidence_label' => 'very_high', 'action_taken' => 'logged',
            'created_at' => now(), 'updated_at' => now(),
        ]);

        DB::table('threat_exclusion_rules')->insert([
            'id' => 1, 'pattern_label' => 'XSS Script Tag', 'path_pattern' => 'x',
            'is_active' => true, 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    // ── helpers ────────────────────────────────────────────────────────────

    /**
     * Every route the package registered, from the router.
     *
     * @return array<int, array{0: string, 1: string, 2: string}> method, uri, surface
     */
    private function packageRoutes(): array
    {
        $surfaces = [
            'api' => 'api/threat-detection',
            'dashboard-data' => 'threat-detection/api',
            'dashboard-page' => 'threat-detection',
        ];

        $found = [];

        foreach (Route::getRoutes() as $route) {
            $uri = $route->uri();

            $surface = match (true) {
                str_starts_with($uri, 'api/threat-detection') => 'api',
                str_starts_with($uri, 'threat-detection/api') => 'dashboard-data',
                $uri === 'threat-detection' => 'dashboard-page',
                default => null,
            };

            if ($surface === null) {
                continue;
            }

            foreach ($route->methods() as $method) {
                if (!in_array($method, ['HEAD', 'OPTIONS'], true)) {
                    $found[] = [$method, $uri, $surface];
                }
            }
        }

        $this->assertNotEmpty(array_intersect_key($surfaces, array_flip(array_column($found, 2))));

        return $found;
    }

    private function concrete(string $uri): string
    {
        return '/' . preg_replace('/\{[^}]+\}/', '1', $uri);
    }

    /** One request, the way a browser or a client would make it. */
    private function hit(string $method, string $uri, ?Authenticatable $user = null): TestResponse
    {
        $request = $this->withSession(['_token' => 'test-token'])
            ->withHeader('X-CSRF-TOKEN', 'test-token');

        if ($user !== null) {
            $request = $request->actingAs($user);
        }

        return $request->json($method, $this->concrete($uri));
    }

    /** @return array<int, string> routes that answered below 400 */
    private function reachable(?Authenticatable $user): array
    {
        $open = [];

        foreach ($this->packageRoutes() as [$method, $uri]) {
            $this->restoreFixtures();

            $status = $this->hit($method, $uri, $user)->getStatusCode();

            if ($status < 400) {
                $open[] = "{$method} {$uri} -> {$status}";
            }
        }

        return $open;
    }

    /**
     * Routes that answered 403 to this caller. Only 403 counts: a route that
     * is open but fails for another reason (a missing id, a validation error)
     * has still got past the gate.
     *
     * Each route gets its own database state, since a write route changes it.
     *
     * @return array<int, string>
     */
    private function refused(?Authenticatable $user): array
    {
        $refused = [];

        foreach ($this->packageRoutes() as [$method, $uri]) {
            $this->restoreFixtures();

            $status = $this->hit($method, $uri, $user)->getStatusCode();

            if ($status === 403) {
                $refused[] = "{$method} {$uri}";
            }
        }

        return $refused;
    }

    private function restoreFixtures(): void
    {
        DB::table('threat_exclusion_rules')->updateOrInsert(
            ['id' => 1],
            ['pattern_label' => 'XSS Script Tag', 'path_pattern' => 'x', 'is_active' => true,
                'created_at' => now(), 'updated_at' => now()]
        );
    }

    // ── the surface under test ─────────────────────────────────────────────

    #[Test]
    public function the_package_registers_exactly_the_routes_this_file_reasons_about(): void
    {
        $bySurface = [];

        foreach ($this->packageRoutes() as [$method, $uri, $surface]) {
            $bySurface[$surface] = ($bySurface[$surface] ?? 0) + 1;
        }

        // 17 reads and 4 writes (two of them change what the firewall does to real
        // visitors: lifting a ban and pausing enforcement), mounted twice, plus the dashboard page. A
        // different number means a route was added or lost: decide which gate it
        // belongs behind, then update this.
        $this->assertEquals(
            ['api' => 21, 'dashboard-data' => 21, 'dashboard-page' => 1],
            $bySurface,
            'the routed surface changed: ' . json_encode($bySurface)
        );
    }

    // ── the defaults ───────────────────────────────────────────────────────

    #[Test]
    public function with_the_default_gates_nothing_answers_a_guest_outside_local(): void
    {
        $this->assertSame([], $this->reachable(null));
    }

    #[Test]
    public function with_the_default_gates_nothing_answers_a_logged_in_user_outside_local(): void
    {
        // "Logged in" is not "allowed to read the security log": on most
        // applications every customer is logged in.
        $this->assertSame([], $this->reachable(new TestUser(true)));
    }

    #[Test]
    public function the_default_gates_open_for_the_local_environment(): void
    {
        $this->app['env'] = 'local';

        $this->assertSame([], $this->refused(null));
    }

    #[Test]
    public function the_default_gates_do_not_open_for_other_environments(): void
    {
        foreach (['production', 'staging', 'testing'] as $environment) {
            $this->app['env'] = $environment;

            $this->assertSame([], $this->reachable(null), "open in {$environment}");
        }
    }

    // ── the application's own gates ────────────────────────────────────────

    private function adminsOnly(): void
    {
        $admin = fn (?TestUser $user = null): bool => $user?->isAdmin === true;

        Gate::define(AuthorizeThreatDetection::VIEW, $admin);
        Gate::define(AuthorizeThreatDetection::MANAGE, $admin);
    }

    #[Test]
    public function a_user_the_gate_admits_can_use_every_route(): void
    {
        $this->adminsOnly();

        $this->assertSame([], $this->refused(new TestUser(true)));
    }

    #[Test]
    public function a_user_the_gate_refuses_can_use_none_of_them(): void
    {
        $this->adminsOnly();

        $this->assertSame([], $this->reachable(new TestUser(false)));
    }

    #[Test]
    public function a_guest_is_refused_when_the_gate_asks_for_a_user(): void
    {
        $this->adminsOnly();

        $this->assertSame([], $this->reachable(null));
    }

    #[Test]
    public function reading_and_changing_what_is_detected_are_separate_privileges(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?TestUser $user = null) => $user !== null);
        Gate::define(AuthorizeThreatDetection::MANAGE, fn (?TestUser $user = null) => $user?->isAdmin === true);

        $reader = new TestUser(false);
        $admin = new TestUser(true);

        foreach (['/api/threat-detection', '/threat-detection/api'] as $base) {
            $this->hit('GET', "{$base}/stats", $reader)->assertOk();

            $this->hit('POST', "{$base}/threats/1/false-positive", $reader)->assertForbidden();
            $this->hit('DELETE', "{$base}/exclusion-rules/1", $reader)->assertForbidden();
            $this->assertSame(1, DB::table('threat_exclusion_rules')->count(), 'a reader changed what is detected');

            $this->hit('DELETE', "{$base}/exclusion-rules/1", $admin)->assertOk();
            $this->assertSame(0, DB::table('threat_exclusion_rules')->count());

            DB::table('threat_exclusion_rules')->insert([
                'id' => 1, 'pattern_label' => 'XSS Script Tag', 'path_pattern' => 'x',
                'is_active' => true, 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
    }

    #[Test]
    public function a_write_needs_the_manage_gate_even_where_the_view_gate_is_open(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?TestUser $user = null) => true);
        // MANAGE left at its default, which refuses outside local.
        Gate::define(AuthorizeThreatDetection::MANAGE, fn (?TestUser $user = null) => false);

        $this->hit('GET', '/api/threat-detection/stats')->assertOk();
        $this->hit('POST', '/api/threat-detection/threats/1/false-positive')->assertForbidden();
    }

    #[Test]
    public function a_before_callback_such_as_a_super_admin_rule_is_honoured(): void
    {
        Gate::before(fn (?TestUser $user = null) => $user?->isAdmin ? true : null);

        $this->assertSame([], $this->refused(new TestUser(true)));
        $this->assertSame([], $this->reachable(new TestUser(false)));
    }

    // ── failing closed ─────────────────────────────────────────────────────

    #[Test]
    public function a_gate_that_throws_refuses_instead_of_failing_open_or_erroring(): void
    {
        $calls = 0;

        // A logged-in user, so Laravel really calls the callback: it refuses a
        // guest before calling any callback that does not accept one.
        Gate::define(AuthorizeThreatDetection::VIEW, function (?TestUser $user = null) use (&$calls) {
            $calls++;

            throw new \RuntimeException('the gate blew up');
        });

        $user = new TestUser(true);

        $this->hit('GET', '/api/threat-detection/stats', $user)->assertForbidden();
        $this->hit('GET', '/threat-detection', $user)->assertForbidden();

        $this->assertSame(2, $calls, 'the gate was never reached, so this proved nothing');
    }

    #[Test]
    public function a_gate_that_throws_on_a_write_refuses_it_too(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?TestUser $user = null) => true);
        Gate::define(AuthorizeThreatDetection::MANAGE, function (?TestUser $user = null) {
            throw new \RuntimeException('the gate blew up');
        });

        $this->hit('DELETE', '/api/threat-detection/exclusion-rules/1', new TestUser(true))->assertForbidden();
        $this->assertSame(1, DB::table('threat_exclusion_rules')->count());
    }

    #[Test]
    public function a_misspelled_ability_on_a_route_refuses_everyone(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?TestUser $user = null) => true);
        Gate::define(AuthorizeThreatDetection::MANAGE, fn (?TestUser $user = null) => true);

        Route::middleware('threat-detection.authorize:mange')->get('/typo', fn () => 'reached');

        $this->get('/typo')->assertForbidden();
    }

    #[Test]
    public function the_middleware_with_no_argument_means_view(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?TestUser $user = null) => false);

        Route::middleware('threat-detection.authorize')->get('/bare', fn () => 'reached');

        $this->get('/bare')->assertForbidden();
    }

    // ── the dashboard works without Sanctum ────────────────────────────────

    /**
     * The regression this design exists for. The dashboard used to fetch its
     * data from routes in Laravel's stateless `api` group, which cannot read the
     * session cookie the page was opened with, so on an application without
     * Sanctum the page loaded and every request it made came back 401.
     */
    #[Test]
    public function the_dashboard_data_is_served_through_the_session_carrying_web_group(): void
    {
        foreach (Route::getRoutes() as $route) {
            if (!str_starts_with($route->uri(), 'threat-detection/api')) {
                continue;
            }

            $middleware = $route->gatherMiddleware();

            $this->assertContains('web', $middleware, "{$route->uri()} has no session");
            $this->assertNotContains('api', $middleware, "{$route->uri()} is in the stateless group");
            $this->assertContains('threat-detection.authorize:view', $middleware);
        }
    }

    #[Test]
    public function a_session_user_the_gate_admits_gets_the_dashboard_and_its_data(): void
    {
        $this->adminsOnly();
        $admin = new TestUser(true);

        $this->hit('GET', '/threat-detection', $admin)->assertOk();
        $this->hit('GET', '/threat-detection/api/stats', $admin)->assertOk();
        $this->hit('GET', '/threat-detection/api/threats', $admin)->assertOk();
    }

    #[Test]
    public function the_page_points_its_requests_at_its_own_data_not_at_the_rest_api(): void
    {
        $this->adminsOnly();

        $html = $this->actingAs(new TestUser(true))->get('/threat-detection')->assertOk()->getContent();

        $this->assertStringContainsString('"\/threat-detection\/api"', $html);
        $this->assertStringNotContainsString('api\/threat-detection', $html);
    }

    // ── what ships ─────────────────────────────────────────────────────────

    #[Test]
    public function the_shipped_config_leaves_the_rest_api_off_and_the_dashboard_in_the_web_group(): void
    {
        $file = file_get_contents(__DIR__ . '/../../config/threat-detection.php');

        // The literal defaults, not env() evaluated here: the test environment
        // sets its own values for these variables.
        $this->assertStringContainsString("'enabled' => env('THREAT_DETECTION_API', false)", $file);
        $this->assertStringContainsString("'enabled' => env('THREAT_DETECTION_DASHBOARD', false)", $file);

        $config = require __DIR__ . '/../../config/threat-detection.php';

        $this->assertSame(['api'], $config['api']['middleware']);
        $this->assertSame(['web'], $config['dashboard']['middleware']);
    }

    #[Test]
    public function the_old_guard_settings_are_gone(): void
    {
        $config = require __DIR__ . '/../../config/threat-detection.php';

        foreach (['guard', 'write_guard', 'role', 'allowed_ips'] as $removed) {
            $this->assertArrayNotHasKey($removed, $config['api']);
            $this->assertArrayNotHasKey($removed, $config['dashboard']);
        }
    }
}
