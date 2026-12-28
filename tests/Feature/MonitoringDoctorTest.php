<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Edge\EdgeSync;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\Test;

class MonitoringDoctorTest extends FirewallTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->app->make(Kernel::class)->pushMiddleware(FirewallMiddleware::class);
    }

    private function statsTable(): void
    {
        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();
    }

    private function doctor(string $expected): void
    {
        $this->artisan('threat-detection:doctor')->expectsOutputToContain($expected)->assertExitCode(0);
    }

    // ── statistics ─────────────────────────────────────────────────────────

    #[Test]
    public function a_missing_stats_table_is_a_warning_with_the_fix(): void
    {
        $this->doctor('There is no threat_stats_minute table');
    }

    #[Test]
    public function a_rollup_that_has_never_run_means_the_scheduler_is_not_running(): void
    {
        $this->statsTable();

        $this->doctor('never been rolled up');
    }

    #[Test]
    public function a_rollup_that_stopped_is_reported_with_how_long_ago(): void
    {
        $this->statsTable();
        Cache::forever(StatsRollup::CURSOR_KEY, intdiv(now()->subMinutes(30)->getTimestamp(), 60));

        $this->doctor('were last rolled up');
    }

    #[Test]
    public function a_recent_rollup_passes(): void
    {
        $this->statsTable();
        Cache::forever(StatsRollup::CURSOR_KEY, intdiv(now()->getTimestamp(), 60) - 1);

        $this->doctor('Traffic statistics are being written');
    }

    #[Test]
    public function statistics_that_are_off_are_not_a_problem(): void
    {
        config(['threat-detection.stats.enabled' => false]);

        $this->doctor('Traffic statistics are off');
    }

    #[Test]
    public function no_counter_backend_is_reported_for_the_charts(): void
    {
        config(['threat-detection.counters.driver' => 'none']);

        $this->doctor('traffic is not counted');
    }

    // ── alerts ─────────────────────────────────────────────────────────────

    #[Test]
    public function a_webhook_that_is_not_https_or_has_no_secret_is_warned_about(): void
    {
        config(['threat-detection.alerts.webhook.url' => 'http://hooks.example.test/x', 'threat-detection.alerts.webhook.secret' => '']);

        $this->doctor('not https://');
        $this->doctor('has no secret');
    }

    #[Test]
    public function a_secured_webhook_is_listed_as_a_channel(): void
    {
        config(['threat-detection.alerts.webhook.url' => 'https://hooks.example.test/x', 'threat-detection.alerts.webhook.secret' => 'abc']);

        $this->doctor('Alerts go to: webhook');
    }

    #[Test]
    public function the_digest_with_no_channel_is_reported(): void
    {
        config(['threat-detection.alerts.digest.enabled' => true]);

        $this->doctor('The digest is on but no alert channel is configured');
    }

    #[Test]
    public function enforcing_with_nobody_to_tell_is_a_warning(): void
    {
        $this->doctor('nobody is told when an address is banned');
    }

    // ── the Cloudflare sync ────────────────────────────────────────────────

    #[Test]
    public function syncing_without_credentials_is_a_warning(): void
    {
        config(['threat-detection.edge.cloudflare.sync' => true]);

        $this->doctor('token, account id or list id is missing');
    }

    private function configureEdge(): void
    {
        config([
            'threat-detection.edge.cloudflare.sync' => true,
            'threat-detection.edge.cloudflare.token' => 't',
            'threat-detection.edge.cloudflare.account_id' => str_repeat('a', 32),
            'threat-detection.edge.cloudflare.list_id' => str_repeat('b', 32),
        ]);
    }

    #[Test]
    public function a_sync_that_has_not_run_a_failed_one_and_a_good_one_are_each_reported(): void
    {
        $this->configureEdge();
        $this->doctor('Cloudflare sync has not run yet');

        $this->app->make(EdgeSync::class)->remember(false, 'Cloudflare answered 403: Authentication error');
        $this->doctor('The last Cloudflare sync failed: Cloudflare answered 403');

        $this->app->make(EdgeSync::class)->remember(true, 'added 2, removed 0');
        $this->doctor('Cloudflare list is in sync');
    }

    #[Test]
    public function a_sync_that_stopped_running_is_reported(): void
    {
        $this->configureEdge();
        Cache::put(EdgeSync::STATUS_KEY, ['at' => now()->subHours(3)->getTimestamp(), 'ok' => true, 'message' => 'x'], 3600);

        $this->doctor('The last Cloudflare sync was');
    }

    #[Test]
    public function the_sync_is_not_mentioned_while_it_is_off(): void
    {
        $this->artisan('threat-detection:doctor')->doesntExpectOutputToContain('Cloudflare sync')->doesntExpectOutputToContain('Cloudflare list is in sync')->assertExitCode(0);
    }

    // ── metrics ────────────────────────────────────────────────────────────

    #[Test]
    public function metrics_without_a_token_or_with_a_short_one_are_warned_about(): void
    {
        config(['threat-detection.metrics.enabled' => true]);
        $this->doctor('there is no token');

        config(['threat-detection.metrics.token' => 'short']);
        $this->doctor('shorter than 32 characters');

        config(['threat-detection.metrics.token' => str_repeat('x', 40)]);
        $this->doctor('Metrics are served behind a token');
    }

    // ── from a ban to an alert, for real ───────────────────────────────────

    #[Test]
    public function a_ban_made_by_the_firewall_reaches_the_webhook(): void
    {
        Http::fake();
        config(['threat-detection.alerts.webhook.url' => 'https://hooks.example.test/x', 'threat-detection.alerts.webhook.secret' => 'abc']);

        $ban = $this->app->make(Escalator::class)->banNow('198.51.100.5', [942100], 'req-9', 'Repeated SQL injection');
        $this->assertNotNull($ban);

        $this->app->terminate();

        Http::assertSent(fn ($request) => $request->url() === 'https://hooks.example.test/x'
            && str_contains($request->body(), '198.51.100.5')
            && str_contains($request->body(), 'Repeated SQL injection'));
    }
}
