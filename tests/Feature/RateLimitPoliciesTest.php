<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Events\RateLimited;
use Dhanush167\ThreatDetection\Firewall\BlockResponder;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Limits\BotVerifier;
use Dhanush167\ThreatDetection\Limits\DnsLookup;
use Dhanush167\ThreatDetection\Limits\RateLimiter;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Dhanush167\ThreatDetection\Tests\Security\TestUser;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class RateLimitPoliciesTest extends FirewallTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['threat-detection.limits.policies' => [
            'api' => ['limit' => 3, 'per' => 60, 'by' => 'ip', 'paths' => ['api/*']],
            'signup' => ['limit' => 2, 'per' => 60, 'by' => 'ip', 'paths' => ['register'], 'methods' => ['POST']],
            'reset' => ['limit' => 2, 'per' => 60, 'by' => 'field:email', 'paths' => ['reset']],
            'export' => ['limit' => 2, 'per' => 60, 'by' => 'user'],
        ]]);

        Route::middleware('threat-detection.firewall')->group(function () {
            Route::any('/api/items', fn () => 'ok');
            Route::any('/register', fn () => 'ok');
            Route::any('/reset', fn () => 'ok');
            Route::any('/other', fn () => 'ok');
        });

        Route::middleware(['threat-detection.firewall', 'threat-detection.limit:export'])->any('/export', fn () => 'ok');
    }

    private function hit(string $path, string $ip = self::CLIENT, string $method = 'GET', array $data = [], array $server = []): TestResponse
    {
        return $this->call($method, $path, $data, [], [], ['REMOTE_ADDR' => $ip] + $server);
    }

    // ── a plain per-address limit ─────────────────────────────────────────

    #[Test]
    public function a_client_over_the_limit_is_refused_with_a_retry_after(): void
    {
        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items')->assertOk();
        }

        $response = $this->hit('/api/items');

        $response->assertStatus(429);
        $this->assertGreaterThanOrEqual(1, (int) $response->headers->get('Retry-After'));
        $this->assertLessThanOrEqual(120, (int) $response->headers->get('Retry-After'));
        $this->assertNotEmpty($response->headers->get('X-Firewall-Request-Id'));
    }

    /** @return array<string, array{0: array<string, string>, 1: string|null}> */
    public static function whatTheClientSaysOfItself(): array
    {
        return [
            'a browser' => [['HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'cors', 'HTTP_COOKIE' => 'a=b', 'HTTP_X_API_KEY' => 'secret'], 'HEADERS: {"sec-fetch-site":"same-origin"}'],
            'a browser without encryption' => [['HTTP_UPGRADE_INSECURE_REQUESTS' => '1'], 'HEADERS: {"upgrade-insecure-requests":"1"}'],
            'a script' => [['HTTP_X_API_KEY' => 'secret'], null],
            'something no browser says' => [['HTTP_SEC_FETCH_SITE' => "x\nBODY: {}", 'HTTP_UPGRADE_INSECURE_REQUESTS' => 'secret'], null],
        ];
    }

    /**
     * @param  array<string, string>  $headers
     */
    #[Test]
    #[DataProvider('whatTheClientSaysOfItself')]
    public function the_row_tells_a_browser_from_a_script_and_holds_nothing_else_of_the_request(array $headers, ?string $payload): void
    {
        foreach (range(1, 4) as $ignored) {
            $this->hit('/api/items', server: $headers);
        }

        $this->assertSame([$payload], DB::table('threat_logs')->where('type', '[limits] Rate Limit Exceeded')->pluck('payload')->all());
    }

    #[Test]
    public function the_limit_is_per_client_and_per_path(): void
    {
        foreach (range(1, 4) as $ignored) {
            $this->hit('/api/items');
        }

        $this->hit('/api/items', '203.0.113.99')->assertOk();
        $this->hit('/other')->assertOk();
    }

    #[Test]
    public function the_refusal_says_too_many_requests_and_reveals_nothing_else(): void
    {
        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items');
        }

        $response = $this->hit('/api/items');
        $response->assertStatus(429)->assertSee('too many requests');

        // The words a visitor reads, before the reference number.
        preg_match('~<main>(.*?)Reference~s', (string) $response->getContent(), $m);
        $visible = strtolower(strip_tags($m[1] ?? ''));

        $this->assertNotSame('', $visible);
        $this->assertDoesNotMatchRegularExpression('/\d/', $visible, 'the limit or the window is disclosed');

        foreach (['api', 'policy', 'limit of', 'per minute', 'items'] as $leak) {
            $this->assertStringNotContainsString($leak, $visible, "the refusal reveals '{$leak}'");
        }
    }

    #[Test]
    public function a_json_client_gets_json_and_the_status_is_configurable(): void
    {
        config(['threat-detection.limits.response.status' => 503, 'threat-detection.limits.response.message' => 'Slow down.']);

        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items');
        }

        $response = $this->hit('/api/items', self::CLIENT, 'GET', [], ['HTTP_ACCEPT' => 'application/json']);

        $response->assertStatus(503)->assertJson(['message' => 'Slow down.']);
        $this->assertArrayHasKey('request_id', $response->json());
        $this->assertNotEmpty($response->headers->get('Retry-After'));
    }

    #[Test]
    public function a_nonsense_status_falls_back_to_429(): void
    {
        config(['threat-detection.limits.response.status' => 200]);

        $response = (new BlockResponder)->limited(request()->duplicate(), 'r', 30);

        $this->assertSame(429, $response->getStatusCode());
        $this->assertSame('30', $response->headers->get('Retry-After'));
    }

    // ── methods, fields, IPv6 ─────────────────────────────────────────────

    #[Test]
    public function a_policy_can_be_limited_to_a_method(): void
    {
        foreach (range(1, 5) as $ignored) {
            $this->hit('/register', self::CLIENT, 'GET')->assertOk();
        }

        $this->hit('/register', self::CLIENT, 'POST')->assertOk();
        $this->hit('/register', self::CLIENT, 'POST')->assertOk();
        $this->hit('/register', self::CLIENT, 'POST')->assertStatus(429);
    }

    #[Test]
    public function a_limit_can_count_by_a_request_field_whatever_the_address(): void
    {
        $this->hit('/reset', '203.0.113.1', 'POST', ['email' => 'Ann@Example.com'])->assertOk();
        $this->hit('/reset', '203.0.113.2', 'POST', ['email' => 'ann@example.com '])->assertOk();

        // The same person, from a third address, in different case and with a stray space.
        $this->hit('/reset', '203.0.113.3', 'POST', ['email' => ' ANN@example.com'])->assertStatus(429);
        $this->hit('/reset', '203.0.113.3', 'POST', ['email' => 'bob@example.com'])->assertOk();
    }

    #[Test]
    public function the_field_is_hashed_before_it_reaches_the_cache(): void
    {
        $this->hit('/reset', self::CLIENT, 'POST', ['email' => 'secret.person@example.com']);

        $store = Cache::getStore();
        $storage = (new \ReflectionProperty($store, 'storage'))->getValue($store);

        $this->assertNotEmpty($storage);
        $this->assertStringNotContainsString('secret.person', implode(' ', array_keys($storage)), 'a username sits in the cache in the clear');
    }

    #[Test]
    public function a_request_without_the_field_shares_one_bucket_for_that_policy(): void
    {
        $this->hit('/reset');
        $this->hit('/reset');

        $this->hit('/reset')->assertStatus(429);
    }

    #[Test]
    public function an_ipv6_client_rotating_through_its_prefix_is_one_client(): void
    {
        $this->hit('/api/items', '2606:2800:220:1::1')->assertOk();
        $this->hit('/api/items', '2606:2800:220:1::2')->assertOk();
        $this->hit('/api/items', '2606:2800:220:1:abcd::3')->assertOk();

        $this->hit('/api/items', '2606:2800:220:1:ffff::4')->assertStatus(429);
        $this->hit('/api/items', '2606:2800:220:2::1')->assertOk();
    }

    #[Test]
    public function the_visitor_behind_cloudflare_is_counted_not_the_edge(): void
    {
        config(['threat-detection.proxy.cloudflare.enabled' => true]);

        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items', '104.16.0.1', 'GET', [], ['HTTP_CF_CONNECTING_IP' => '198.51.100.7'])->assertOk();
        }

        $this->hit('/api/items', '104.16.0.1', 'GET', [], ['HTTP_CF_CONNECTING_IP' => '198.51.100.7'])->assertStatus(429);
        $this->hit('/api/items', '104.16.0.1', 'GET', [], ['HTTP_CF_CONNECTING_IP' => '198.51.100.8'])->assertOk();
    }

    // ── per user ──────────────────────────────────────────────────────────

    #[Test]
    public function a_per_user_limit_is_applied_by_the_route_middleware_where_the_user_is_known(): void
    {
        $ann = new TestUser;
        $ann->id = 1;
        $bob = new TestUser;
        $bob->id = 2;

        $this->actingAs($ann);
        $this->hit('/export')->assertOk();
        $this->hit('/export', '203.0.113.7')->assertOk();   // from another address: still Ann
        $this->hit('/export')->assertStatus(429);

        $this->actingAs($bob);
        $this->hit('/export')->assertOk();
    }

    #[Test]
    public function the_global_middleware_does_not_count_a_per_user_policy_per_address(): void
    {
        // Not behind the route middleware: the policy is named but nothing applies it.
        Route::middleware('threat-detection.firewall')->any('/export-unlimited', fn () => 'ok');

        foreach (range(1, 6) as $ignored) {
            $this->hit('/export-unlimited')->assertOk();
        }
    }

    #[Test]
    public function guests_are_counted_by_address_not_as_one_shared_user(): void
    {
        $this->hit('/export')->assertOk();
        $this->hit('/export')->assertOk();
        $this->hit('/export')->assertStatus(429);

        $this->hit('/export', '203.0.113.99')->assertOk();
    }

    #[Test]
    public function a_policy_counted_globally_is_not_counted_again_by_the_route_middleware(): void
    {
        config(['threat-detection.limits.policies.api.paths' => ['both']]);
        Route::middleware(['threat-detection.firewall', 'threat-detection.limit:api'])->any('/both', fn () => 'ok');

        // Limit 3: if each request were counted twice, the third would be refused.
        foreach (range(1, 3) as $ignored) {
            $this->hit('/both')->assertOk();
        }

        $this->hit('/both')->assertStatus(429);
    }

    // ── monitor mode, and who is not counted ──────────────────────────────

    #[Test]
    public function in_monitor_mode_nothing_is_refused_and_the_breach_is_recorded(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        foreach (range(1, 6) as $ignored) {
            $this->hit('/api/items')->assertOk();
        }

        $row = DB::table('threat_logs')->where('type', '[limits] Rate Limit Exceeded')->first();

        $this->assertNotNull($row);
        $this->assertSame('would_block', $row->action_taken);
        $this->assertSame('medium', $row->threat_level);
        $this->assertSame('910050', $row->rule_ids);
    }

    #[Test]
    public function a_breach_is_recorded_once_per_window_but_every_request_dispatches_an_event(): void
    {
        Event::fake([RateLimited::class]);

        foreach (range(1, 7) as $ignored) {
            $this->hit('/api/items');
        }

        $this->assertSame(1, DB::table('threat_logs')->where('type', '[limits] Rate Limit Exceeded')->count());
        $this->assertSame('blocked', DB::table('threat_logs')->where('type', '[limits] Rate Limit Exceeded')->value('action_taken'));
        Event::assertDispatchedTimes(RateLimited::class, 4);
        Event::assertDispatched(RateLimited::class, fn ($e) => $e->kind === 'policy' && $e->name === 'api' && $e->enforced && $e->retryAfter >= 1);
    }

    #[Test]
    public function a_whitelisted_a_bypassed_and_a_paused_client_are_not_refused(): void
    {
        config(['threat-detection.whitelisted_ips' => ['203.0.113.10'], 'threat-detection.firewall.bypass_ips' => ['203.0.113.11']]);

        foreach (range(1, 8) as $ignored) {
            $this->hit('/api/items', '203.0.113.10')->assertOk();
            $this->hit('/api/items', '203.0.113.11')->assertOk();
        }

        $this->artisan('threat-detection:enforcement', ['action' => 'pause'])->assertExitCode(0);

        foreach (range(1, 8) as $ignored) {
            $this->hit('/api/items', '203.0.113.12')->assertOk();
        }
    }

    #[Test]
    public function the_limit_is_decided_before_the_request_is_scanned(): void
    {
        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items');
        }

        DB::table('threat_logs')->delete();
        Cache::forget('threat-detection:counter:strikes:' . self::CLIENT);

        $response = $this->call('GET', '/api/items?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $response->assertStatus(429);
        $types = DB::table('threat_logs')->pluck('type')->all();

        $this->assertNotContains('[middleware] SQL Injection UNION', $types, 'a flood must not cost a pass through the rules');
    }

    #[Test]
    public function a_limit_alone_does_not_ban(): void
    {
        foreach (range(1, 30) as $ignored) {
            $this->hit('/api/items');
        }

        $this->assertSame(0, DB::table('threat_bans')->count());
    }

    // ── failing open ──────────────────────────────────────────────────────

    #[Test]
    public function without_a_counter_backend_nothing_is_limited(): void
    {
        config(['threat-detection.counters.driver' => 'none']);

        foreach (range(1, 10) as $ignored) {
            $this->hit('/api/items')->assertOk();
        }
    }

    #[Test]
    public function a_broken_policy_is_skipped_and_the_rest_still_apply(): void
    {
        Log::spy();
        config(['threat-detection.limits.policies' => ['broken' => ['per' => 60], 'api' => ['limit' => 1, 'per' => 60, 'paths' => ['api/*']]]]);

        $this->hit('/api/items')->assertOk();
        $this->hit('/api/items')->assertStatus(429);

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'limits.policies has entries that were skipped'))->once();
    }

    #[Test]
    public function a_failure_in_the_limiter_lets_the_request_through(): void
    {
        $this->app->singleton(RateLimiter::class, fn () => throw new \RuntimeException('limiter bug'));

        $this->hit('/api/items')->assertOk();
    }

    #[Test]
    public function a_failure_in_the_route_limiter_lets_the_request_through(): void
    {
        $this->app->singleton(RateLimiter::class, fn () => throw new \RuntimeException('limiter bug'));

        $this->hit('/export')->assertOk();
    }

    #[Test]
    public function a_listener_that_throws_does_not_stop_the_refusal(): void
    {
        Event::listen(RateLimited::class, fn () => throw new \RuntimeException('listener bug'));

        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items');
        }

        $this->hit('/api/items')->assertStatus(429);
    }

    // ── verified crawlers ─────────────────────────────────────────────────

    #[Test]
    public function a_verified_crawler_is_not_rate_limited_and_a_forged_one_is_after_one_request(): void
    {
        $dns = new class implements DnsLookup
        {
            /** @var array<string, string> */
            public array $reverse = ['66.249.66.1' => 'crawl-66-249-66-1.googlebot.com'];

            /** @var array<string, array<int, string>> */
            public array $forward = ['crawl-66-249-66-1.googlebot.com' => ['66.249.66.1']];

            public function reverse(string $ip): ?string
            {
                return $this->reverse[$ip] ?? null;
            }

            public function forward(string $host): array
            {
                return $this->forward[$host] ?? [];
            }
        };
        $this->app->instance(DnsLookup::class, $dns);
        $this->app->forgetInstance(BotVerifier::class);

        $google = ['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'];

        // The real crawler: far over the limit of three, never refused.
        foreach (range(1, 10) as $ignored) {
            $this->hit('/api/items', '66.249.66.1', 'GET', [], $google)->assertOk();
        }

        // A forger gets the benefit of the doubt once, then is found out after that response.
        $this->hit('/api/items', '203.0.113.200', 'GET', [], $google)->assertOk();

        foreach (range(1, 3) as $ignored) {
            $this->hit('/api/items', '203.0.113.200', 'GET', [], $google);
        }

        $this->hit('/api/items', '203.0.113.200', 'GET', [], $google)->assertStatus(429);
    }

    #[Test]
    public function the_firewall_middleware_is_what_applies_the_global_policies(): void
    {
        $this->assertTrue(is_subclass_of(FirewallMiddleware::class, ThreatDetectionMiddleware::class));
    }
}
