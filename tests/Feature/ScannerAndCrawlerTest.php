<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Limits\BotVerifier;
use Dhanush167\ThreatDetection\Limits\DnsLookup;
use Dhanush167\ThreatDetection\Limits\ScannerWatch;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Dhanush167\ThreatDetection\Tests\Support\FakeDns;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\Test;

class ScannerAndCrawlerTest extends FirewallTestCase
{
    private const GOOGLE = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'threat-detection.limits.scanners' => ['enabled' => true, 'not_found' => 5, 'window' => 60, 'probes' => 3, 'probe_window' => 300],
            'threat-detection.skip_paths' => ['health', 'assets/*'],
            'threat-detection.firewall.bans.strikes' => 99,
        ]);

        // Anything not otherwise routed is a 404, or 200 for the probe paths so the two counters are separate.
        Route::middleware('threat-detection.firewall')->any('/{path}', function (string $path) {
            return match (true) {
                in_array($path, ['.env', 'wp-login.php', 'phpmyadmin', 'server-status'], true) => response('ok', 200),
                $path === 'teapot' => response('no', 418),
                $path === 'boom' => response('no', 500),
                $path === 'denied' => response('no', 403),
                default => response('nothing here', 404),
            };
        })->where('path', '.*');
    }

    private function visit(string $path, string $ip = self::CLIENT, array $server = []): TestResponse
    {
        return $this->call('GET', $path, [], [], [], ['REMOTE_ADDR' => $ip] + $server);
    }

    private function bans(): array
    {
        return DB::table('threat_bans')->get()->all();
    }

    private function fakeDns(FakeDns $dns): void
    {
        $this->app->instance(DnsLookup::class, $dns);
        $this->app->forgetInstance(BotVerifier::class);
    }

    // ── a run of 404s ─────────────────────────────────────────────────────

    #[Test]
    public function an_address_that_gets_a_run_of_404s_is_banned_and_then_refused(): void
    {
        foreach (range(1, 4) as $i) {
            $this->visit("/nope-{$i}")->assertStatus(404);
        }
        $this->assertSame([], $this->bans(), 'four is not a scan');

        $this->visit('/nope-5')->assertStatus(404);   // this one crosses the line, and is still answered

        $this->assertCount(1, $this->bans());
        $this->assertSame(self::CLIENT, $this->bans()[0]->address);
        $this->assertStringContainsString('Scanner', (string) $this->bans()[0]->reason);
        $this->assertSame('910055', $this->bans()[0]->rule_ids);

        $this->visit('/anything')->assertForbidden();
    }

    #[Test]
    public function counting_a_404_never_changes_the_response(): void
    {
        foreach (range(1, 8) as $i) {
            $r = $this->visit("/missing-{$i}", '203.0.113.' . (100 + $i));
            $r->assertStatus(404)->assertSee('nothing here');
        }

        // And the crossing request itself.
        foreach (range(1, 5) as $i) {
            $last = $this->visit("/gone-{$i}", '203.0.113.50');
        }

        $last->assertStatus(404)->assertSee('nothing here');
    }

    #[Test]
    public function only_404s_count_not_other_errors(): void
    {
        foreach (range(1, 10) as $ignored) {
            $this->visit('/teapot');
            $this->visit('/boom');
            $this->visit('/denied');
        }

        $this->assertSame([], $this->bans());
    }

    #[Test]
    public function the_404s_have_to_be_close_together(): void
    {
        foreach (range(1, 4) as $i) {
            $this->visit("/nope-{$i}");
        }

        $this->travel(61)->seconds();

        foreach (range(5, 8) as $i) {
            $this->visit("/nope-{$i}");
        }

        $this->assertSame([], $this->bans(), 'eight 404s over two windows is not a burst');
    }

    #[Test]
    public function missing_assets_are_not_counted(): void
    {
        foreach (range(1, 12) as $i) {
            $this->visit("/assets/old-{$i}.css")->assertStatus(404);
        }

        $this->assertSame([], $this->bans());
    }

    #[Test]
    public function each_address_is_counted_on_its_own(): void
    {
        foreach (range(1, 4) as $i) {
            $this->visit("/nope-{$i}", '203.0.113.1');
            $this->visit("/nope-{$i}", '203.0.113.2');
        }

        $this->assertSame([], $this->bans());
    }

    // ── a run of probes ───────────────────────────────────────────────────

    #[Test]
    public function a_run_of_requests_for_probe_paths_is_a_scan(): void
    {
        $this->visit('/.env')->assertOk();
        $this->visit('/wp-login.php')->assertOk();
        $this->assertSame([], $this->bans());

        $this->visit('/phpmyadmin')->assertOk();   // the third crosses the line

        $this->assertCount(1, $this->bans());
        $this->assertStringContainsString('only ever probed', (string) $this->bans()[0]->reason);
        $this->visit('/')->assertForbidden();
    }

    #[Test]
    public function one_probe_is_not_a_scan(): void
    {
        $this->visit('/.env')->assertOk();

        $this->assertSame([], $this->bans());
    }

    // ── what is recorded ──────────────────────────────────────────────────

    #[Test]
    public function the_scan_is_recorded_once_with_what_was_done(): void
    {
        foreach (range(1, 9) as $i) {
            $this->visit("/nope-{$i}");
        }

        $rows = DB::table('threat_logs')->where('type', '[limits] Scanner Behaviour')->get();

        $this->assertCount(1, $rows);
        $this->assertSame('blocked', $rows[0]->action_taken);
        $this->assertSame('medium', $rows[0]->threat_level);
        $this->assertCount(1, $this->bans(), 'the crossing is one event, not one ban per request after it');
    }

    // ── monitor mode, and who is never banned ─────────────────────────────

    #[Test]
    public function in_monitor_mode_a_scanner_is_recorded_and_never_banned(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        foreach (range(1, 9) as $i) {
            $this->visit("/nope-{$i}")->assertStatus(404);
        }

        $this->assertSame([], $this->bans());
        $this->assertSame('would_block', DB::table('threat_logs')->where('type', '[limits] Scanner Behaviour')->value('action_taken'));
    }

    #[Test]
    public function a_private_address_is_noticed_but_not_banned_and_the_row_says_so(): void
    {
        foreach (range(1, 6) as $i) {
            $this->visit("/nope-{$i}", '10.0.0.5');
        }

        $this->assertSame([], $this->bans());
        $this->assertSame('logged', DB::table('threat_logs')->where('type', '[limits] Scanner Behaviour')->value('action_taken'), 'it must not claim a block that did not happen');
    }

    #[Test]
    public function a_whitelisted_and_a_bypassed_address_are_never_counted(): void
    {
        config(['threat-detection.whitelisted_ips' => ['203.0.113.10'], 'threat-detection.firewall.bypass_ips' => ['203.0.113.11']]);

        foreach (range(1, 12) as $i) {
            $this->visit("/nope-{$i}", '203.0.113.10');
            $this->visit("/nope-{$i}", '203.0.113.11');
        }

        $this->assertSame([], $this->bans());
    }

    #[Test]
    public function it_can_be_switched_off(): void
    {
        config(['threat-detection.limits.scanners.enabled' => false]);

        foreach (range(1, 12) as $i) {
            $this->visit("/nope-{$i}");
        }
        $this->visit('/.env');
        $this->visit('/wp-login.php');
        $this->visit('/phpmyadmin');

        $this->assertSame([], $this->bans());
    }

    #[Test]
    public function a_failure_counting_a_404_never_changes_the_response(): void
    {
        Log::spy();
        $this->app->singleton(ScannerWatch::class, fn () => throw new \RuntimeException('watch bug'));

        $this->visit('/nope')->assertStatus(404)->assertSee('nothing here');

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'could not count a 404'))->atLeast()->once();
    }

    // ── search-engine crawlers ────────────────────────────────────────────

    #[Test]
    public function a_verified_crawler_with_stale_links_is_never_banned(): void
    {
        $this->fakeDns(FakeDns::withGooglebot());

        foreach (range(1, 30) as $i) {
            $this->visit("/old-page-{$i}", '66.249.66.1', ['HTTP_USER_AGENT' => self::GOOGLE])->assertStatus(404);
        }

        $this->assertSame([], $this->bans(), 'banning the crawler removes the site from search results');
    }

    #[Test]
    public function a_forged_crawler_is_banned_like_anyone_else(): void
    {
        $this->fakeDns(FakeDns::withGooglebot());   // 203.0.113.50 is not in it

        foreach (range(1, 30) as $i) {
            $this->visit("/old-page-{$i}", self::CLIENT, ['HTTP_USER_AGENT' => self::GOOGLE]);
        }

        $this->assertCount(1, $this->bans());
    }

    #[Test]
    public function a_crawler_is_not_excused_an_attack_in_its_request(): void
    {
        $this->fakeDns(FakeDns::withGooglebot());

        $this->call('GET', '/p?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => '66.249.66.1', 'HTTP_USER_AGENT' => self::GOOGLE])
            ->assertForbidden();
    }

    #[Test]
    public function with_verification_off_a_claim_is_not_trusted_at_all(): void
    {
        config(['threat-detection.limits.bots.verify' => false]);
        $this->fakeDns(FakeDns::withGooglebot());

        foreach (range(1, 10) as $i) {
            $this->visit("/old-{$i}", '66.249.66.1', ['HTTP_USER_AGENT' => self::GOOGLE]);
        }

        $this->assertCount(1, $this->bans(), 'a User-Agent alone must not be an exemption');
    }
}
