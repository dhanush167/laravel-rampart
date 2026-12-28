<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

class FirewallEndpointsTest extends FirewallTestCase
{
    private const API = '/api/threat-detection';

    protected function setUp(): void
    {
        parent::setUp();

        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();
    }

    private function seedRows(int $count): void
    {
        for ($i = 1; $i <= $count; $i++) {
            DB::table('threat_logs')->insert([
                'ip_address' => "198.51.100.{$i}", 'url' => "https://example.test/p{$i}?q=secret-token-{$i}", 'user_agent' => 'SensitiveAgent/1.0',
                'type' => '[web] SQL Injection', 'payload' => "payload-{$i}", 'threat_level' => 'high', 'action_taken' => 'blocked',
                'created_at' => now(), 'updated_at' => now(),
            ]);
        }
    }

    // ── status ─────────────────────────────────────────────────────────────

    #[Test]
    public function status_reports_the_mode_the_bans_and_the_stats(): void
    {
        $this->app->make(BanStore::class)->ban('198.51.100.9', now()->addHour(), 'repeated attacks');

        $data = $this->getJson(self::API . '/firewall')->assertOk()->json('data');

        $this->assertSame('enforce', $data['mode']['configured']);
        $this->assertSame('enforce', $data['mode']['effective']);
        $this->assertFalse($data['mode']['paused']);
        $this->assertSame(1, $data['bans']['active']);
        $this->assertSame('198.51.100.9', $data['bans']['items'][0]['address']);
        $this->assertTrue($data['stats']['available']);
        $this->assertTrue($data['can_manage']);
    }

    #[Test]
    public function a_paused_firewall_is_shown_as_monitoring(): void
    {
        $this->app->make(EnforcementState::class)->pause(600);

        $mode = $this->getJson(self::API . '/firewall')->json('data.mode');

        $this->assertTrue($mode['paused']);
        $this->assertSame('monitor', $mode['effective']);
        $this->assertSame('enforce', $mode['configured']);
    }

    #[Test]
    public function status_names_the_alert_channels_but_never_their_addresses_or_secrets(): void
    {
        config([
            'threat-detection.alerts.webhook.url' => 'https://hooks.example.test/secret-path-123',
            'threat-detection.alerts.webhook.secret' => 'topsecret-value',
            'threat-detection.alerts.mail.to' => 'ops@example.test',
        ]);

        $response = $this->getJson(self::API . '/firewall')->assertOk();

        $this->assertEqualsCanonicalizing(['webhook', 'mail'], $response->json('data.alert_channels'));

        foreach (['secret-path-123', 'topsecret-value', 'ops@example.test'] as $private) {
            $this->assertStringNotContainsString($private, (string) $response->getContent());
        }
    }

    #[Test]
    public function without_the_stats_table_status_says_so_instead_of_failing(): void
    {
        Schema::drop('threat_stats_minute');

        $this->getJson(self::API . '/firewall')->assertOk()->assertJsonPath('data.stats.available', false);
    }

    // ── the live feed ──────────────────────────────────────────────────────

    #[Test]
    public function the_first_poll_returns_the_latest_rows_oldest_first(): void
    {
        $this->seedRows(5);

        $data = $this->getJson(self::API . '/events?limit=3')->assertOk()->json('data');

        $this->assertSame(['198.51.100.3', '198.51.100.4', '198.51.100.5'], array_column($data['events'], 'ip_address'));
        $this->assertSame(5, $data['last_id']);
    }

    #[Test]
    public function a_later_poll_returns_only_what_is_newer(): void
    {
        $this->seedRows(3);
        $this->seedRows(2);

        $data = $this->getJson(self::API . '/events?since_id=4')->json('data');

        $this->assertSame([5], array_column($data['events'], 'id'));
    }

    #[Test]
    public function a_poll_with_nothing_new_is_a_304_with_no_body(): void
    {
        $this->seedRows(3);

        $first = $this->getJson(self::API . '/events?since_id=2');
        $etag = $first->headers->get('ETag');
        $this->assertNotEmpty($etag);

        $again = $this->withHeaders(['If-None-Match' => $etag])->getJson(self::API . '/events?since_id=2');
        $again->assertStatus(304);
        $this->assertSame('', (string) $again->getContent());

        // A new row changes the validator, so it is not a 304.
        $this->seedRows(1);
        $this->withHeaders(['If-None-Match' => $etag])->getJson(self::API . '/events?since_id=2')->assertOk();
    }

    #[Test]
    public function a_time_carries_its_zone_so_another_browser_zone_shows_the_right_clock(): void
    {
        config(['app.timezone' => 'Asia/Colombo']);
        DB::table('threat_logs')->insert([
            'ip_address' => '198.51.100.1', 'url' => 'https://example.test/', 'type' => '[web] x', 'threat_level' => 'high',
            'action_taken' => 'logged', 'created_at' => '2026-06-01 12:00:00', 'updated_at' => '2026-06-01 12:00:00',
        ]);

        $at = $this->getJson(self::API . '/events')->json('data.events.0.created_at');

        $this->assertSame('2026-06-01T12:00:00+05:30', $at);
    }

    #[Test]
    public function the_feed_carries_no_payload_and_no_user_agent(): void
    {
        $this->seedRows(2);

        $response = $this->getJson(self::API . '/events')->assertOk();
        $body = (string) $response->getContent();

        $this->assertStringNotContainsString('payload-1', $body);
        $this->assertStringNotContainsString('SensitiveAgent', $body);
        $this->assertArrayNotHasKey('payload', $response->json('data.events.0'));
    }

    #[Test]
    public function the_limit_is_bounded(): void
    {
        $this->seedRows(3);

        $this->getJson(self::API . '/events?limit=100000')->assertOk();
        $this->getJson(self::API . '/events?limit=-5')->assertOk()->assertJsonCount(1, 'data.events');
        $this->getJson(self::API . '/events?since_id=abc')->assertOk();
    }

    #[Test]
    public function an_empty_log_is_an_empty_feed(): void
    {
        $this->getJson(self::API . '/events')->assertOk()->assertJsonPath('data.events', [])->assertJsonPath('data.last_id', 0);
    }

    #[Test]
    public function the_traffic_endpoint_returns_a_series_and_the_top_rules(): void
    {
        $this->getJson(self::API . '/stats/traffic?hours=6')
            ->assertOk()
            ->assertJsonStructure(['data' => ['available', 'series', 'top_rules']]);
    }

    #[Test]
    public function every_response_forbids_sniffing_and_caching_by_shared_proxies(): void
    {
        $response = $this->getJson(self::API . '/firewall');

        $response->assertHeader('X-Content-Type-Options', 'nosniff');
        $this->assertStringContainsString('private', (string) $response->headers->get('Cache-Control'));
    }

    // ── lifting a ban ──────────────────────────────────────────────────────

    #[Test]
    public function a_ban_can_be_lifted(): void
    {
        $bans = $this->app->make(BanStore::class);
        $bans->ban('198.51.100.9', now()->addHour(), 'x');

        $this->postJson(self::API . '/bans/lift', ['address' => '198.51.100.9'])->assertOk()->assertJsonPath('data.lifted', 1);

        $this->assertSame(0, $bans->activeCount());
    }

    #[Test]
    public function lifting_something_that_is_not_an_address_is_refused_without_touching_the_bans(): void
    {
        $bans = $this->app->make(BanStore::class);
        $bans->ban('198.51.100.9', now()->addHour(), 'x');

        foreach (['not-an-ip', '', '198.51.100.0/99', ['198.51.100.9'], null] as $bad) {
            $this->postJson(self::API . '/bans/lift', ['address' => $bad])->assertStatus(422);
        }

        $this->postJson(self::API . '/bans/lift', [])->assertStatus(422);
        $this->assertSame(1, $bans->activeCount());
    }

    // ── pausing enforcement ────────────────────────────────────────────────

    #[Test]
    public function enforcement_can_be_paused_and_resumed(): void
    {
        $state = $this->app->make(EnforcementState::class);

        $this->postJson(self::API . '/enforcement', ['action' => 'pause', 'minutes' => 30])->assertOk()->assertJsonPath('data.paused', true);
        $this->assertTrue($state->isPaused());
        $this->attack()->assertOk();

        $this->postJson(self::API . '/enforcement', ['action' => 'resume'])->assertOk()->assertJsonPath('data.paused', false);
        $this->assertFalse($state->isPaused());
        $this->attack('/p', '203.0.113.77')->assertForbidden();
    }

    #[Test]
    public function a_pause_has_a_bounded_length_and_an_unknown_action_is_refused(): void
    {
        foreach ([0, -1, 1441, 'forever', 1.5, null] as $minutes) {
            $this->postJson(self::API . '/enforcement', ['action' => 'pause', 'minutes' => $minutes])->assertStatus(422);
        }

        $this->postJson(self::API . '/enforcement', ['action' => 'disable'])->assertStatus(422);
        $this->postJson(self::API . '/enforcement', [])->assertStatus(422);

        $this->assertFalse($this->app->make(EnforcementState::class)->isPaused());
    }

    // ── who may do it ──────────────────────────────────────────────────────

    #[Test]
    public function someone_who_may_only_view_cannot_lift_a_ban_or_pause_enforcement(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?Authenticatable $user = null) => true);
        Gate::define(AuthorizeThreatDetection::MANAGE, fn (?Authenticatable $user = null) => false);

        $bans = $this->app->make(BanStore::class);
        $bans->ban('198.51.100.9', now()->addHour(), 'x');

        $this->getJson(self::API . '/firewall')->assertOk()->assertJsonPath('data.can_manage', false);
        $this->getJson(self::API . '/events')->assertOk();

        $this->postJson(self::API . '/bans/lift', ['address' => '198.51.100.9'])->assertForbidden();
        $this->postJson(self::API . '/enforcement', ['action' => 'pause', 'minutes' => 60])->assertForbidden();

        $this->assertSame(1, $bans->activeCount(), 'a reader lifted a ban');
        $this->assertFalse($this->app->make(EnforcementState::class)->isPaused(), 'a reader paused enforcement');
    }

    #[Test]
    public function the_live_endpoints_are_closed_to_someone_who_may_not_view(): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?Authenticatable $user = null) => false);

        foreach (['/firewall', '/events', '/stats/traffic'] as $path) {
            $this->getJson(self::API . $path)->assertForbidden();
        }
    }
}
