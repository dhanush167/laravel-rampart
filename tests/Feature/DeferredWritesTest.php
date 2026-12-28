<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Notifications\ThreatAlertSlack;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * Detections leave the visitor's clock, without losing the ones that matter.
 *
 * The middleware is called directly, so nothing terminates the application
 * until the test says so: the gap between handle() and terminate() is the
 * moment the response has been sent and the write has not happened.
 */
class DeferredWritesTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled' => true,
            'threat-detection.detection_mode' => 'strict',
            'threat-detection.min_confidence' => 0,
            'threat-detection.skip_paths' => [],
            'threat-detection.only_paths' => [],
            'threat-detection.whitelisted_ips' => [],
            'threat-detection.api_route_filtering.enabled' => false,
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
        ]);

        Cache::flush();
    }

    private function handle(string $uri): Response
    {
        $request = Request::create($uri, 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.50']);

        return $this->app->make(ThreatDetectionMiddleware::class)->handle($request, fn () => new Response('OK', 200));
    }

    private function rows(): int
    {
        return DB::table('threat_logs')->count();
    }

    #[Test]
    public function a_medium_detection_is_written_after_the_response_not_before(): void
    {
        $this->assertSame(200, $this->handle('/.env')->getStatusCode());
        $this->assertSame(0, $this->rows(), 'the write ran before the response was released');

        $this->app->terminate();

        $this->assertGreaterThan(0, $this->rows());
    }

    #[Test]
    public function terminating_twice_does_not_write_twice(): void
    {
        $this->handle('/.env');

        $this->app->terminate();
        $once = $this->rows();

        $this->app->terminate();

        $this->assertGreaterThan(0, $once);
        $this->assertSame($once, $this->rows());
    }

    #[Test]
    public function a_high_severity_detection_is_written_before_the_application_runs(): void
    {
        $this->handle('/search?q=' . urlencode("' UNION SELECT password FROM users--"));

        $this->assertGreaterThan(0, $this->rows(), 'a high detection waited for termination, so a process-killing request could lose it');
    }

    #[Test]
    public function deferral_can_be_switched_off(): void
    {
        config(['threat-detection.queue.defer' => false]);

        $this->handle('/.env');

        $this->assertGreaterThan(0, $this->rows());
    }

    #[Test]
    public function a_direct_call_to_the_service_always_writes_at_once(): void
    {
        app('threat-detection')->detectAndLogFromRequest(Request::create('/.env', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.50']));

        $this->assertGreaterThan(0, $this->rows());
    }

    #[Test]
    public function a_failing_deferred_write_is_logged_and_never_thrown_from_terminate(): void
    {
        $this->handle('/.env');

        DB::statement('drop table threat_logs');
        Log::spy();

        $this->app->terminate();

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'ThreatDetectionMiddleware Error'))->atLeast()->once();
    }

    #[Test]
    public function a_failed_deferred_write_does_not_mute_the_threat(): void
    {
        $this->handle('/.env');
        DB::statement('drop table threat_logs');
        $this->app->terminate();

        $this->createThreatLogsTable();

        // The dedup mark is set only after a successful write, so the same
        // probe is recorded the next time it is seen.
        $this->handle('/.env');
        $this->app->terminate();

        $this->assertGreaterThan(0, $this->rows());
    }

    // ── Slack ─────────────────────────────────────────────────────────────

    #[Test]
    public function the_slack_call_has_a_short_timeout(): void
    {
        $seen = [];

        Http::fake(function ($request, $options) use (&$seen) {
            $seen = $options;

            return Http::response('ok', 200);
        });

        ThreatAlertSlack::send('https://hooks.slack.example/services/T/B/X', ['ip_address' => '203.0.113.9', 'url' => 'http://x/', 'type' => 't', 'threat_level' => 'high', 'action_taken' => 'logged']);

        $this->assertSame(3, $seen['timeout'] ?? null, 'the default is 30 seconds');
        $this->assertSame(2, $seen['connect_timeout'] ?? null);
    }

    #[Test]
    public function alerts_are_capped_per_minute_and_the_cap_is_logged_once(): void
    {
        Http::fake(['*' => Http::response('ok', 200)]);
        config(['threat-detection.notifications.max_per_minute' => 3]);
        Log::spy();

        foreach (range(1, 10) as $i) {
            ThreatAlertSlack::send('https://hooks.slack.example/services/T/B/X', ['ip_address' => "203.0.113.{$i}", 'url' => 'http://x/', 'type' => 't', 'threat_level' => 'high', 'action_taken' => 'logged']);
        }

        Http::assertSentCount(3);
        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'Slack alerts in a minute'))->once();
    }

    #[Test]
    public function a_cap_of_zero_means_no_cap(): void
    {
        Http::fake(['*' => Http::response('ok', 200)]);
        config(['threat-detection.notifications.max_per_minute' => 0]);

        foreach (range(1, 30) as $i) {
            ThreatAlertSlack::send('https://hooks.slack.example/services/T/B/X', ['ip_address' => "203.0.113.{$i}", 'url' => 'http://x/', 'type' => 't', 'threat_level' => 'high', 'action_taken' => 'logged']);
        }

        Http::assertSentCount(30);
    }
}
