<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Events\RequestBlocked;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\BlockResponder;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

class FirewallEnforcementTest extends FirewallTestCase
{
    // ── the modes ─────────────────────────────────────────────────────────

    #[Test]
    public function monitor_mode_refuses_nothing_and_says_what_it_would_have_done(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->attack()->assertOk();

        $actions = array_unique(array_map(fn ($r) => $r->action_taken, $this->rows()));

        $this->assertSame(['would_block'], $actions);
    }

    #[Test]
    public function enforce_mode_refuses_an_attack_and_records_it_as_blocked(): void
    {
        $this->attack()->assertForbidden();

        $this->assertContains('blocked', array_map(fn ($r) => $r->action_taken, $this->rows()));
    }

    #[Test]
    public function enforce_mode_serves_clean_requests(): void
    {
        $this->clean()->assertOk()->assertSee('ok');
        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function off_mode_does_nothing_at_all(): void
    {
        config(['threat-detection.firewall.mode' => 'off']);

        $this->attack()->assertOk();
        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function a_mode_nobody_recognises_is_monitor_not_enforce_and_not_off(): void
    {
        Log::spy();
        config(['threat-detection.firewall.mode' => 'enforcing']);

        $this->attack()->assertOk();

        $this->assertNotSame([], $this->rows(), 'detection was switched off by a typo');
        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, "'enforcing'"))->once();
    }

    #[Test]
    public function the_old_passive_middleware_never_refuses_even_when_the_mode_says_enforce(): void
    {
        Route::middleware('threat-detect')->any('/passive', fn () => 'ok');

        $this->call('GET', '/passive?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertOk();

        $this->assertNotSame([], $this->rows(), 'it still records');
        $this->assertSame(['logged'], array_unique(array_map(fn ($r) => $r->action_taken, $this->rows())));
    }

    // ── what the client is shown ──────────────────────────────────────────

    #[Test]
    public function the_block_page_carries_a_reference_and_reveals_nothing_else(): void
    {
        $response = $this->attack();

        $response->assertForbidden();
        $id = $response->headers->get('X-Firewall-Request-Id');

        $this->assertSame(26, strlen((string) $id));
        $response->assertSee($id);
        $this->assertSame('no-store, private', $response->headers->get('Cache-Control'));

        $body = $response->getContent();

        foreach (['UNION', 'SELECT', 'password', 'SQL', 'rule', '110', 'score', 'anomaly', 'threshold'] as $leak) {
            $this->assertStringNotContainsStringIgnoringCase($leak, $body, "the block page reveals '{$leak}'");
        }

        foreach ($response->headers->all() as $name => $values) {
            $this->assertStringNotContainsStringIgnoringCase('SQL', implode(' ', $values), "header {$name} reveals the rule");
        }
    }

    #[Test]
    public function the_reference_leads_to_the_row(): void
    {
        $id = $this->attack()->headers->get('X-Firewall-Request-Id');

        $this->assertNotEmpty(DB::table('threat_logs')->where('request_id', $id)->get(), 'the visitor quotes a number that matches nothing');
    }

    #[Test]
    public function a_client_that_asks_for_json_gets_json(): void
    {
        $response = $this->call('GET', '/api/p?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_ACCEPT' => 'application/json']);

        $response->assertForbidden()->assertJsonStructure(['message', 'request_id']);
        $this->assertSame($response->headers->get('X-Firewall-Request-Id'), $response->json('request_id'));
        $this->assertSame(['message', 'request_id'], array_keys($response->json()));
    }

    #[Test]
    public function the_status_and_message_are_configurable_and_nonsense_falls_back(): void
    {
        config(['threat-detection.firewall.response.status' => 406, 'threat-detection.firewall.response.message' => 'Nope.']);
        $this->attack()->assertStatus(406)->assertSee('Nope.');

        Cache::flush();
        config(['threat-detection.firewall.response.status' => 200]);
        $this->attack('/p', '203.0.113.51')->assertForbidden();
    }

    #[Test]
    public function an_applications_own_block_view_is_used_and_a_broken_one_falls_back(): void
    {
        $dir = sys_get_temp_dir() . '/td-views-' . bin2hex(random_bytes(4));
        mkdir($dir);
        file_put_contents("{$dir}/mine.blade.php", 'CUSTOM {{ $requestId }}');
        file_put_contents("{$dir}/broken.blade.php", '{{ $nope->explodes() }}');
        view()->addLocation($dir);

        config(['threat-detection.firewall.response.view' => 'mine']);
        $custom = $this->attack();
        $custom->assertForbidden()->assertSee('CUSTOM ' . $custom->headers->get('X-Firewall-Request-Id'));

        Cache::flush();
        config(['threat-detection.firewall.response.view' => 'broken']);
        $this->attack('/p', '203.0.113.52')->assertForbidden()->assertSee('Reference');

        unlink("{$dir}/mine.blade.php");
        unlink("{$dir}/broken.blade.php");
        rmdir($dir);
    }

    #[Test]
    public function the_request_id_on_the_page_is_escaped(): void
    {
        $this->app->bind(BlockResponder::class, fn () => new BlockResponder);

        $html = (new BlockResponder)->respond(request()->duplicate(), '<script>alert(1)</script>')->getContent();

        $this->assertStringNotContainsString('<script>alert(1)</script>', $html);
    }

    // ── which requests, which paths ───────────────────────────────────────

    #[Test]
    public function paths_can_be_monitored_while_the_rest_is_enforced(): void
    {
        config(['threat-detection.firewall.monitor_paths' => ['webhooks/*']]);

        $this->attack('/webhooks/x')->assertOk();
        $this->attack('/p', '203.0.113.53')->assertForbidden();
    }

    #[Test]
    public function paths_can_be_enforced_while_the_rest_is_monitored(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor', 'threat-detection.firewall.enforce_paths' => ['login']]);

        $this->attack('/login')->assertForbidden();
        $this->attack('/p', '203.0.113.54')->assertOk();
    }

    #[Test]
    public function an_encoded_path_cannot_be_used_to_escape_enforcement(): void
    {
        config(['threat-detection.firewall.monitor_paths' => ['webhooks/*']]);

        // %2F decodes to a slash for the router but is not one in the raw path.
        $this->attack('/webhooks%2Fx', '203.0.113.55')->assertForbidden();
    }

    #[Test]
    public function an_encoded_path_can_bring_a_path_into_enforcement(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor', 'threat-detection.firewall.enforce_paths' => ['login']]);

        $this->attack('/%6Cogin')->assertForbidden();
    }

    #[Test]
    public function skip_paths_are_neither_scanned_nor_refused(): void
    {
        $this->attack('/health')->assertOk();
        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function a_refusal_made_of_medium_findings_is_logged_though_those_rows_are_written_after_the_response(): void
    {
        // Directory traversal and the sensitive file it names are each medium
        // (3 + 3), so it is refused on the sum, and every row is deferred.
        $response = $this->call('GET', '/p?f=' . urlencode('../../../../etc/passwd'), [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $response->assertForbidden();

        $levels = DB::table('threat_logs')->where('request_id', $response->headers->get('X-Firewall-Request-Id'))->pluck('threat_level')->unique()->all();

        $this->assertSame(['medium'], $levels, 'a refusal on medium findings left no row to match its reference');
    }

    // ── what counts towards a block ───────────────────────────────────────

    #[Test]
    public function a_noisy_rule_is_recorded_but_cannot_block(): void
    {
        // A low-severity, paranoia-3 rule, made heavy enough to reach the threshold alone.
        config(['threat-detection.scoring.weights' => ['high' => 5, 'medium' => 3, 'low' => 5]]);

        $noisy = $this->call('GET', '/p?q=' . urlencode('please select the best option from the list'), [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $noisy->assertOk();
        $this->assertNotSame([], $this->rows(), 'it is still recorded');
        $this->assertGreaterThanOrEqual(5, (int) $this->rows()[0]->anomaly_score, 'and scored in full');

        // Not "would_block": it would not have been, because the part of the
        // score that may block is zero.
        $this->assertSame(['logged'], array_unique(array_map(fn ($r) => $r->action_taken, $this->rows())));
    }

    #[Test]
    public function raising_the_paranoia_level_lets_the_noisy_rule_block(): void
    {
        config(['threat-detection.scoring.weights' => ['high' => 5, 'medium' => 3, 'low' => 5], 'threat-detection.firewall.paranoia_level' => 4]);

        $this->call('GET', '/p?q=' . urlencode('please select the best option from the list'), [], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertForbidden();
    }

    #[Test]
    public function an_excluded_finding_does_not_get_a_request_refused(): void
    {
        $this->addExclusionScoping();
        app(ExclusionRuleService::class)->createScoped('SQL Injection UNION');
        app(ExclusionRuleService::class)->createScoped('SQL SELECT Query');

        $this->attack()->assertOk();
    }

    #[Test]
    public function the_false_positive_workflow_works_from_the_reference(): void
    {
        $this->addExclusionScoping();

        $id = $this->attack()->headers->get('X-Firewall-Request-Id');
        $row = DB::table('threat_logs')->where('request_id', $id)->where('type', 'like', '%SQL Injection UNION%')->first();

        $this->assertNotNull($row);
        $this->assertNotNull(app(ExclusionRuleService::class)->createFromThreat((int) $row->id));
        app(ExclusionRuleService::class)->createScoped('SQL SELECT Query');

        Cache::flush();
        $this->attack('/p', '203.0.113.56')->assertOk();
    }

    // ── whitelists and bypass ─────────────────────────────────────────────

    #[Test]
    public function a_whitelisted_address_is_not_inspected_by_default(): void
    {
        config(['threat-detection.whitelisted_ips' => [self::CLIENT]]);

        $this->attack()->assertOk();
        $this->assertSame([], $this->rows(), 'the whitelist has always meant not looked at');
    }

    #[Test]
    public function a_whitelisted_address_can_be_inspected_but_is_never_refused(): void
    {
        config(['threat-detection.whitelisted_ips' => [self::CLIENT], 'threat-detection.firewall.whitelist' => 'inspect']);

        $this->attack()->assertOk();

        $this->assertNotSame([], $this->rows(), 'a whitelisted address that attacks must stay visible');
        $this->assertSame(['would_block'], array_unique(array_map(fn ($r) => $r->action_taken, $this->rows())));
    }

    #[Test]
    public function a_bypassed_address_is_skipped_entirely_even_when_whitelists_are_inspected(): void
    {
        config(['threat-detection.firewall.bypass_ips' => ['203.0.113.0/24'], 'threat-detection.firewall.whitelist' => 'inspect']);

        $this->attack()->assertOk();
        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function the_static_blocklist_is_enforced_without_scanning(): void
    {
        config(['threat-detection.blocklisted_ips' => ['198.51.100.0/24']]);

        $this->clean('/p', '198.51.100.7')->assertForbidden();
        $this->assertSame([], $this->rows(), 'a blocklisted address is refused before it is scanned');
    }

    #[Test]
    public function the_whitelist_wins_over_the_blocklist(): void
    {
        config(['threat-detection.blocklisted_ips' => ['198.51.100.0/24'], 'threat-detection.whitelisted_ips' => ['198.51.100.7']]);

        $this->clean('/p', '198.51.100.7')->assertOk();
    }

    #[Test]
    public function the_blocklist_is_not_enforced_in_monitor_mode(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor', 'threat-detection.blocklisted_ips' => ['198.51.100.0/24']]);

        $this->clean('/p', '198.51.100.7')->assertOk();
    }

    // ── a refused request is always written down ──────────────────────────

    #[Test]
    public function a_refused_request_is_logged_past_the_confidence_floor(): void
    {
        config(['threat-detection.min_confidence' => 100]);

        $id = $this->attack()->assertForbidden()->headers->get('X-Firewall-Request-Id');

        $this->assertNotEmpty(DB::table('threat_logs')->where('request_id', $id)->get(), 'the floor hid a refused request');
    }

    #[Test]
    public function so_is_one_that_would_only_have_been_refused(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor', 'threat-detection.min_confidence' => 100]);

        $this->attack()->assertOk();

        // Monitor mode is there to show what enforcing would do. Kept out of the log, this
        // one would first be noticed when enforcing refuses it.
        $this->assertSame(['would_block'], array_values(array_unique(array_column($this->rows(), 'action_taken'))));
    }

    #[Test]
    public function the_floor_goes_on_hiding_what_would_not_be_refused(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);
        $traversal = fn (string $ip) => $this->call('GET', '/p?file=' . urlencode('../../../reports'), [], [], [], ['REMOTE_ADDR' => $ip])->assertOk();

        $traversal('198.51.100.1');
        $this->assertSame(['logged'], array_values(array_unique(array_column($this->rows(), 'action_taken'))));

        config(['threat-detection.min_confidence' => 100]);
        $before = count($this->rows());
        $traversal('198.51.100.2');

        $this->assertCount($before, $this->rows());
    }

    #[Test]
    public function a_repeat_refusal_is_logged_though_the_same_attack_was_logged_a_moment_ago(): void
    {
        $first = $this->attack()->headers->get('X-Firewall-Request-Id');
        $second = $this->attack()->headers->get('X-Firewall-Request-Id');

        $this->assertNotSame($first, $second);
        $this->assertNotEmpty(DB::table('threat_logs')->where('request_id', $second)->get(), 'the second reference leads nowhere');
    }

    #[Test]
    public function a_request_that_is_only_monitored_is_still_deduplicated_as_before(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->attack();
        $after = count($this->rows());
        $this->attack();

        $this->assertSame($after, count($this->rows()));
    }

    // ── events ────────────────────────────────────────────────────────────

    #[Test]
    public function every_refusal_dispatches_an_event_with_the_reason(): void
    {
        Event::fake([RequestBlocked::class]);

        $response = $this->attack();

        Event::assertDispatched(RequestBlocked::class, fn ($e) => $e->reason === 'score'
            && $e->ipAddress === self::CLIENT
            && $e->requestId === $response->headers->get('X-Firewall-Request-Id')
            && $e->score >= 5
            && $e->ruleIds !== []
            && $e->path === '/p');
    }

    #[Test]
    public function a_listener_that_throws_does_not_stop_the_refusal(): void
    {
        Event::listen(RequestBlocked::class, fn () => throw new \RuntimeException('listener bug'));

        $this->attack()->assertForbidden();
    }

    // ── failing open ──────────────────────────────────────────────────────

    #[Test]
    public function an_unwell_log_does_not_let_an_attack_through(): void
    {
        DB::statement('drop table threat_logs');

        $this->attack()->assertForbidden();
    }

    #[Test]
    public function a_failure_in_the_firewall_itself_lets_the_request_through(): void
    {
        $this->app->singleton(BlockResponder::class, fn () => new class extends BlockResponder
        {
            public function respond(Request $request, string $requestId, ?int $retryAfter = null): Response
            {
                throw new \RuntimeException('responder bug');
            }
        });
        Log::spy();

        $this->attack()->assertOk();

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'FirewallMiddleware Error'))->atLeast()->once();
    }

    #[Test]
    public function a_failure_counting_strikes_does_not_stop_the_refusal(): void
    {
        $this->app->singleton(Escalator::class, fn () => throw new \RuntimeException('escalator bug'));

        $this->attack()->assertForbidden();
    }

    #[Test]
    public function a_part_of_the_firewall_that_cannot_be_built_never_makes_the_request_a_500(): void
    {
        // Every one of the firewall's own parts, broken in turn.
        foreach ([EnforcementState::class, BanStore::class, BlockResponder::class] as $broken) {
            $this->app->singleton($broken, fn () => throw new \RuntimeException("{$broken} cannot be built"));

            $this->attack('/p', '203.0.113.' . random_int(100, 200))->assertOk();

            $this->app->forgetInstance($broken);
        }
    }

    // ── registered twice ──────────────────────────────────────────────────

    #[Test]
    public function registered_with_the_passive_middleware_a_request_is_not_processed_twice(): void
    {
        Route::middleware([ThreatDetectionMiddleware::class, FirewallMiddleware::class])->any('/both-a', fn () => 'ok');
        Route::middleware([FirewallMiddleware::class, ThreatDetectionMiddleware::class])->any('/both-b', fn () => 'ok');

        $this->call('GET', '/both-b?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertForbidden();
        $once = count($this->rows());
        $this->assertGreaterThan(0, $once);

        DB::table('threat_logs')->delete();
        Cache::flush();

        $this->call('GET', '/both-a?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => '203.0.113.60'])->assertForbidden();
        $this->assertSame($once, count($this->rows()), 'the passive middleware ran first and the firewall scanned the request again');
    }

    // ── the emergency stop ────────────────────────────────────────────────

    #[Test]
    public function a_paused_firewall_stops_refusing_and_keeps_recording(): void
    {
        app(EnforcementState::class)->pause();

        $this->attack()->assertOk();

        $this->assertNotSame([], $this->rows(), 'detection must go on while enforcement is paused');
        $this->assertSame(['would_block'], array_unique(array_map(fn ($r) => $r->action_taken, $this->rows())));

        app(EnforcementState::class)->resume();
        Cache::flush();
        $this->attack('/p', '203.0.113.61')->assertForbidden();
    }

    #[Test]
    public function a_pause_can_expire_by_itself(): void
    {
        app(EnforcementState::class)->pause(600);

        $this->assertTrue(app(EnforcementState::class)->isPaused());
        $this->attack()->assertOk();

        $this->travel(11)->minutes();

        $this->assertFalse(app(EnforcementState::class)->isPaused(), 'a pause with an expiry must not outlive it');
        $this->attack('/p', '203.0.113.99')->assertForbidden();
    }

    #[Test]
    public function an_unreadable_pause_switch_means_paused_never_enforcing_blindly(): void
    {
        Log::spy();
        Cache::shouldReceive('has')->with(EnforcementState::PAUSE_KEY)->andThrow(new \RuntimeException('cache down'));

        $this->assertTrue((new EnforcementState)->isPaused());

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'paused until it can'))->once();
    }
}
