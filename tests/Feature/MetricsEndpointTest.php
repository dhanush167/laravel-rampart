<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;

class MetricsEndpointTest extends FirewallTestCase
{
    private const TOKEN = 'metrics-token-0123456789abcdef0123456789abcdef';

    private const PATH = '/threat-detection/metrics';

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('threat-detection.metrics.enabled', true);
        $app['config']->set('threat-detection.metrics.token', self::TOKEN);
    }

    protected function setUp(): void
    {
        parent::setUp();

        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();
    }

    private function scrape(?string $token = self::TOKEN, string $ip = '198.51.100.20'): TestResponse
    {
        return $this->call('GET', self::PATH, [], [], [], ['REMOTE_ADDR' => $ip] + ($token === null ? [] : ['HTTP_AUTHORIZATION' => "Bearer {$token}"]));
    }

    #[Test]
    public function a_scraper_with_the_token_gets_prometheus_text(): void
    {
        $response = $this->scrape()->assertOk();

        $this->assertStringStartsWith('text/plain; version=0.0.4', (string) $response->headers->get('Content-Type'));
        $body = (string) $response->getContent();

        foreach (['threat_detection_requests_total', 'threat_detection_blocked_total', 'threat_detection_active_bans', 'threat_detection_mode{mode="enforce"} 1', 'threat_detection_last_rollup_timestamp_seconds'] as $metric) {
            $this->assertStringContainsString($metric, $body);
        }

        $this->assertStringEndsWith("\n", $body);
    }

    #[Test]
    public function it_is_not_behind_the_dashboards_gate_or_session(): void
    {
        Gate::define('viewThreatDetection', fn () => false);

        $this->scrape()->assertOk();
    }

    #[Test]
    public function a_wrong_missing_or_malformed_token_is_a_401_that_reveals_nothing(): void
    {
        foreach ([null, 'wrong', self::TOKEN . 'x', substr(self::TOKEN, 1), ''] as $token) {
            $response = $this->scrape($token)->assertStatus(401);

            $this->assertSame('Bearer', $response->headers->get('WWW-Authenticate'));
            $this->assertStringNotContainsString('threat_detection', (string) $response->getContent());
        }
    }

    #[Test]
    public function a_token_in_the_query_string_is_not_accepted(): void
    {
        $this->call('GET', self::PATH . '?token=' . self::TOKEN, [], [], [], ['REMOTE_ADDR' => '198.51.100.20'])->assertStatus(401);
    }

    #[Test]
    public function with_no_token_configured_it_answers_nobody_not_everybody(): void
    {
        config(['threat-detection.metrics.token' => '']);

        $this->scrape('')->assertNotFound();
        $this->scrape(null)->assertNotFound();
        $this->scrape('anything')->assertNotFound();
    }

    #[Test]
    public function an_address_outside_the_allowlist_is_told_nothing_exists(): void
    {
        config(['threat-detection.metrics.allowed_ips' => ['203.0.113.0/24']]);

        $this->scrape(self::TOKEN, '198.51.100.20')->assertNotFound();
        $this->scrape(self::TOKEN, '203.0.113.9')->assertOk();
    }

    #[Test]
    public function it_publishes_totals_and_a_bounded_set_of_rules_but_no_address_or_path(): void
    {
        Carbon::setTestNow(Carbon::parse('2026-06-01 12:00:10', 'UTC'));

        $this->attack('/p', '198.51.100.77')->assertForbidden();
        $this->app->make(BanStore::class)->ban('198.51.100.88', now()->addHour(), 'secret reason text');

        Carbon::setTestNow(now()->addMinute());
        $this->app->make(StatsRollup::class)->run();

        $body = (string) $this->scrape()->assertOk()->getContent();

        $this->assertMatchesRegularExpression('/^threat_detection_blocked_total 1$/m', $body);
        $this->assertMatchesRegularExpression('/^threat_detection_rule_hits_total\{rule="\d+"\} 1$/m', $body);
        $this->assertMatchesRegularExpression('/^threat_detection_active_bans 1$/m', $body);

        foreach (['198.51.100', 'secret reason', '/p', 'UNION'] as $private) {
            $this->assertStringNotContainsString($private, $body);
        }

        Carbon::setTestNow();
    }

    #[Test]
    public function the_rule_label_is_limited_to_twenty_series(): void
    {
        $rows = [];

        for ($id = 1; $id <= 60; $id++) {
            $rows[] = ['minute' => StatsRollup::TOTALS_MINUTE, 'dimension' => "rule:{$id}", 'count' => $id];
        }

        DB::table('threat_stats_minute')->insert($rows);

        $body = (string) $this->scrape()->getContent();

        $this->assertSame(20, preg_match_all('/^threat_detection_rule_hits_total\{/m', $body));
        $this->assertStringContainsString('rule="60"', $body, 'the most frequent rule is missing');
        $this->assertStringNotContainsString('rule="1"}', $body);
    }

    #[Test]
    public function a_paused_firewall_is_reported_as_monitoring(): void
    {
        $this->app->make(EnforcementState::class)->pause(600);

        $body = (string) $this->scrape()->getContent();

        $this->assertStringContainsString('threat_detection_mode{mode="monitor"} 1', $body);
        $this->assertStringContainsString('threat_detection_mode{mode="enforce"} 0', $body);
        $this->assertStringContainsString('threat_detection_enforcement_paused 1', $body);
    }

    #[Test]
    public function the_response_is_never_cached(): void
    {
        $this->assertStringContainsString('no-store', (string) $this->scrape()->headers->get('Cache-Control'));
    }
}
