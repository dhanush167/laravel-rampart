<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;

/**
 * Where the middleware is registered decides which requests it can see.
 *
 * Middleware in a route group or in the `web` group only runs once the router
 * has matched a route. A request for a path no route serves — /wp-admin,
 * /.env, /phpmyadmin on an app that has none of them — is a 404 raised before
 * any group middleware is gathered, so the very probes that probe tracking
 * exists for never reach it. Only global middleware runs ahead of routing.
 *
 * The README tells people to register it globally for that reason. This file
 * is what keeps that advice true, and it pins the other half too: in the web
 * group the middleware still sees every request that does reach a route.
 */
class MiddlewareScopeTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'threat-detection.enabled' => true,
            'threat-detection.detection_mode' => 'strict',
            'threat-detection.min_confidence' => 0,
            'threat-detection.skip_paths' => [],
            'threat-detection.only_paths' => [],
            'threat-detection.whitelisted_ips' => [],
            'threat-detection.api_route_filtering.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.queue.enabled' => false,
            'threat-detection.probe_tracking.enabled' => true,
            'cache.default' => 'array',
        ]);

        Route::get('/real-page', fn () => 'ok');
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    #[Test]
    public function a_probe_for_a_path_no_route_serves_is_missed_by_group_middleware(): void
    {
        $this->app->make(Router::class)->pushMiddlewareToGroup('web', ThreatDetectionMiddleware::class);

        $this->get('/wp-admin')->assertNotFound();

        $this->assertDatabaseMissing('threat_logs', ['type' => '[probe] WordPress Admin']);
    }

    #[Test]
    public function a_probe_for_a_path_no_route_serves_is_seen_by_global_middleware(): void
    {
        $this->app->make(Kernel::class)->pushMiddleware(ThreatDetectionMiddleware::class);

        $this->get('/wp-admin')->assertNotFound();

        $this->assertDatabaseHas('threat_logs', ['type' => '[probe] WordPress Admin']);
    }

    #[Test]
    public function a_payload_on_a_real_route_is_seen_either_way(): void
    {
        $this->app->make(Kernel::class)->pushMiddleware(ThreatDetectionMiddleware::class);

        $this->get('/real-page?q=' . urlencode("1' UNION SELECT password FROM users--"))->assertOk();

        $this->assertDatabaseHas('threat_logs', ['type' => '[middleware] SQL Injection UNION']);
    }
}
