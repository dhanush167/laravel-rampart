<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Events\RequestBlocked;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Rules\Decision;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class FirewallBansTest extends FirewallTestCase
{
    private function bans(): BanStore
    {
        return app(BanStore::class);
    }

    /** Refuse an address enough times to ban it. */
    private function offend(string $ip, int $times = 3, string $path = '/p'): void
    {
        for ($i = 0; $i < $times; $i++) {
            $this->attack($path, $ip)->assertForbidden();
        }
    }

    /** @return array<int, object> */
    private function banRows(): array
    {
        return DB::table('threat_bans')->orderBy('id')->get()->all();
    }

    // ── escalation ────────────────────────────────────────────────────────

    #[Test]
    public function an_address_is_banned_after_enough_refusals(): void
    {
        $this->offend(self::CLIENT, 2);
        $this->assertSame([], $this->banRows(), 'two strikes is not enough');

        $this->attack('/p', self::CLIENT)->assertForbidden();

        $rows = $this->banRows();

        $this->assertCount(1, $rows);
        $this->assertSame(self::CLIENT, $rows[0]->address);
        $this->assertSame('auto', $rows[0]->source);
        $this->assertNotEmpty($rows[0]->rule_ids, 'the ban says which rules caused it');
        $this->assertNotEmpty($rows[0]->request_id);
        $this->assertEqualsWithDelta(900, Carbon::parse($rows[0]->expires_at)->diffInSeconds(now(), true), 5);
    }

    #[Test]
    public function a_banned_address_is_refused_without_being_scanned(): void
    {
        $this->offend(self::CLIENT);
        $rowsBefore = count($this->rows());

        $response = $this->clean('/p', self::CLIENT);

        $response->assertForbidden();
        $this->assertSame($rowsBefore, count($this->rows()), 'a banned address must cost one lookup, and write nothing');
        $this->assertNotEmpty($response->headers->get('Retry-After'));
        $this->assertLessThanOrEqual(900, (int) $response->headers->get('Retry-After'));
    }

    #[Test]
    public function other_addresses_are_unaffected_by_a_ban(): void
    {
        $this->offend(self::CLIENT);

        $this->clean('/p', '203.0.113.200')->assertOk();
    }

    #[Test]
    public function a_ban_ends(): void
    {
        $this->offend(self::CLIENT);
        $this->clean('/p', self::CLIENT)->assertForbidden();

        $this->travel(16)->minutes();
        Cache::flush();
        BanStore::flushCaches();

        $this->clean('/p', self::CLIENT)->assertOk();
    }

    #[Test]
    public function every_refusal_of_a_banned_address_dispatches_an_event_with_the_reason(): void
    {
        $this->offend(self::CLIENT);
        Event::fake([RequestBlocked::class]);

        $this->clean('/p', self::CLIENT);

        Event::assertDispatched(RequestBlocked::class, fn ($e) => $e->reason === 'ban' && $e->ipAddress === self::CLIENT);
    }

    #[Test]
    public function banning_dispatches_an_event(): void
    {
        Event::fake([IpBanned::class]);

        $this->offend(self::CLIENT);

        Event::assertDispatched(IpBanned::class, fn ($e) => $e->ban->address === self::CLIENT && $e->ruleIds !== []);
    }

    #[Test]
    public function the_thresholds_are_configurable(): void
    {
        config(['threat-detection.firewall.bans.strikes' => 1, 'threat-detection.firewall.bans.duration' => 60]);

        $this->offend(self::CLIENT, 1);

        $this->assertCount(1, $this->banRows());
        $this->assertEqualsWithDelta(60, Carbon::parse($this->banRows()[0]->expires_at)->diffInSeconds(now(), true), 5);
    }

    #[Test]
    public function bans_can_be_switched_off_while_refusal_continues(): void
    {
        config(['threat-detection.firewall.bans.enabled' => false]);

        $this->offend(self::CLIENT, 6);

        $this->assertSame([], $this->banRows());
    }

    #[Test]
    public function nonsense_ban_settings_fall_back_instead_of_banning_on_the_first_request(): void
    {
        config(['threat-detection.firewall.bans.strikes' => 0, 'threat-detection.firewall.bans.window' => 'ten', 'threat-detection.firewall.bans.duration' => -5]);

        $this->offend(self::CLIENT, 2);
        $this->assertSame([], $this->banRows());

        $this->attack('/p', self::CLIENT)->assertForbidden();
        $this->assertCount(1, $this->banRows());
        $this->assertEqualsWithDelta(900, Carbon::parse($this->banRows()[0]->expires_at)->diffInSeconds(now(), true), 5);
    }

    // ── escalation of repeat offenders ────────────────────────────────────

    #[Test]
    public function each_earlier_ban_doubles_the_next(): void
    {
        $this->bans()->ban(self::CLIENT, now()->subDays(2), 'earlier', 'auto');
        $this->bans()->ban(self::CLIENT, now()->subDay(), 'earlier', 'auto');

        $this->offend(self::CLIENT);

        $latest = array_values(array_filter($this->banRows(), fn ($r) => Carbon::parse($r->expires_at)->isFuture()))[0];

        $this->assertEqualsWithDelta(3600, Carbon::parse($latest->expires_at)->diffInSeconds(now(), true), 5, '900 s doubled twice');
    }

    #[Test]
    public function the_duration_is_capped(): void
    {
        config(['threat-detection.firewall.bans.max_duration' => 1200]);

        foreach (range(1, 5) as $i) {
            $this->bans()->ban(self::CLIENT, now()->subHours($i), 'earlier', 'auto');
        }

        $this->offend(self::CLIENT);

        $latest = array_values(array_filter($this->banRows(), fn ($r) => Carbon::parse($r->expires_at)->isFuture()))[0];

        $this->assertEqualsWithDelta(1200, Carbon::parse($latest->expires_at)->diffInSeconds(now(), true), 5);
    }

    #[Test]
    public function escalation_can_be_switched_off(): void
    {
        config(['threat-detection.firewall.bans.escalate' => false]);
        $this->bans()->ban(self::CLIENT, now()->subDay(), 'earlier', 'auto');

        $this->offend(self::CLIENT);

        $latest = array_values(array_filter($this->banRows(), fn ($r) => Carbon::parse($r->expires_at)->isFuture()))[0];

        $this->assertEqualsWithDelta(900, Carbon::parse($latest->expires_at)->diffInSeconds(now(), true), 5);
    }

    #[Test]
    public function bans_older_than_thirty_days_are_forgotten(): void
    {
        DB::table('threat_bans')->insert(['address' => self::CLIENT, 'source' => 'auto', 'expires_at' => now()->subDays(40), 'created_at' => now()->subDays(41), 'updated_at' => now()->subDays(41)]);

        $this->assertSame(0, $this->bans()->priorBans(self::CLIENT, 30));
    }

    // ── what an automatic ban will not do ─────────────────────────────────

    /** @return array<string, array{0: string}> */
    public static function addressesThatMustNeverBeBanned(): array
    {
        return [
            'a private address (an untrusted load balancer)' => ['10.0.0.5'],
            'another private range' => ['192.168.1.20'],
            'loopback' => ['127.0.0.1'],
            'link-local' => ['169.254.10.10'],
        ];
    }

    #[Test]
    #[DataProvider('addressesThatMustNeverBeBanned')]
    public function a_non_public_address_is_refused_but_never_banned(string $ip): void
    {
        $this->offend($ip, 6);

        $this->assertSame([], $this->banRows(), "{$ip} was banned: if it is a proxy, that is every visitor");
    }

    #[Test]
    public function a_private_address_can_be_banned_if_the_operator_says_so(): void
    {
        config(['threat-detection.firewall.bans.allow_private' => true]);

        $this->offend('10.0.0.5');

        $this->assertCount(1, $this->banRows());
    }

    #[Test]
    public function a_cloudflare_edge_address_is_never_banned(): void
    {
        // The connection is from Cloudflare and carries no CF-Connecting-IP, so
        // the visitor was not identified: the address in hand is the edge's.
        $this->offend('104.16.0.1', 6);

        $this->assertSame([], $this->banRows());
    }

    #[Test]
    public function a_banned_address_is_refused_on_skipped_paths_too(): void
    {
        config(['threat-detection.skip_paths' => ['health', 'webhooks/*']]);

        $this->clean('/health')->assertOk();

        $this->bans()->ban(self::CLIENT, now()->addHour(), 'test', 'manual');

        $this->clean('/health')->assertForbidden();
        $this->attack('/webhooks/x')->assertForbidden();
        $this->clean('/health', '203.0.113.51')->assertOk();
        $this->assertSame([], $this->rows(), 'a skipped path is still not scanned');
    }

    #[Test]
    public function a_blocklisted_address_is_refused_on_skipped_paths_too(): void
    {
        config(['threat-detection.blocklisted_ips' => [self::CLIENT]]);

        $this->clean('/health')->assertForbidden();
        $this->clean('/health', '203.0.113.51')->assertOk();
    }

    #[Test]
    public function a_ban_does_not_refuse_a_skipped_path_unless_enforcing(): void
    {
        $this->bans()->ban(self::CLIENT, now()->addHour(), 'test', 'manual');
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->clean('/health')->assertOk();
    }

    #[Test]
    public function a_visitor_behind_cloudflare_is_banned_by_their_own_address_not_the_edges(): void
    {
        config(['threat-detection.proxy.cloudflare.enabled' => true]);

        for ($i = 0; $i < 3; $i++) {
            $this->attack('/p', '104.16.0.1', ['HTTP_CF_CONNECTING_IP' => '198.51.100.77'])->assertForbidden();
        }

        $this->assertSame(['198.51.100.77'], array_column($this->banRows(), 'address'));
        $this->clean('/p', '104.16.0.1')->assertOk();
    }

    #[Test]
    public function a_whitelisted_address_is_never_banned_whatever_reaches_the_escalator(): void
    {
        config(['threat-detection.whitelisted_ips' => ['198.51.100.9']]);

        $this->assertStringContainsString('whitelisted', (string) app(Escalator::class)->mayBan('198.51.100.9'));
        $this->assertNull(app(Escalator::class)->mayBan('198.51.100.10'));
    }

    #[Test]
    public function a_full_ban_list_stops_adding_to_it(): void
    {
        config(['threat-detection.firewall.bans.max_active' => 1]);
        $this->bans()->ban('198.51.100.1', now()->addDay(), 'x', 'manual');

        $this->offend('203.0.113.80', 5);

        $this->assertCount(1, $this->banRows());
    }

    #[Test]
    public function a_flood_of_new_bans_trips_the_breaker_and_says_why(): void
    {
        Log::spy();
        config(['threat-detection.firewall.bans.max_per_window' => 2]);

        foreach (['203.0.113.81', '203.0.113.82', '203.0.113.83', '203.0.113.84'] as $ip) {
            $this->offend($ip);
        }

        $this->assertCount(2, $this->banRows(), 'the breaker did not stop automatic bans');
        $this->attack('/p', '203.0.113.84')->assertForbidden();
        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'automatic bans have stopped'))->once();
    }

    #[Test]
    public function without_a_counter_backend_nothing_is_banned_but_requests_are_still_refused(): void
    {
        config(['threat-detection.counters.driver' => 'none']);

        $this->offend(self::CLIENT, 6);

        $this->assertSame([], $this->banRows());
    }

    #[Test]
    public function a_ban_that_cannot_be_recorded_still_refuses_the_request(): void
    {
        DB::statement('drop table threat_bans');
        Log::spy();

        $this->offend(self::CLIENT, 4);

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'could not be recorded'))->atLeast()->once();
    }

    // ── IPv6 ──────────────────────────────────────────────────────────────

    #[Test]
    public function strikes_from_one_ipv6_prefix_add_up_and_the_ban_covers_the_prefix(): void
    {
        $this->attack('/p', '2606:2800:220:1::1')->assertForbidden();
        $this->attack('/p', '2606:2800:220:1::2')->assertForbidden();
        $this->attack('/p', '2606:2800:220:1:aaaa::3')->assertForbidden();

        $this->assertSame(['2606:2800:220:1::/64'], array_column($this->banRows(), 'address'));
        $this->clean('/p', '2606:2800:220:1:ffff::9')->assertForbidden();
        $this->clean('/p', '2606:2800:220:2::1')->assertOk();
    }

    // ── manual bans and ranges ────────────────────────────────────────────

    #[Test]
    public function a_range_banned_by_hand_refuses_every_member(): void
    {
        $this->bans()->ban('198.51.100.0/24', now()->addDay(), 'scrapers', 'manual');

        $this->clean('/p', '198.51.100.7')->assertForbidden();
        $this->clean('/p', '198.51.100.250')->assertForbidden();
        $this->clean('/p', '198.51.101.7')->assertOk();
    }

    #[Test]
    public function a_ban_with_no_end_stays(): void
    {
        $this->bans()->ban('198.51.100.7', null, 'forever', 'manual');

        $this->travel(400)->days();
        BanStore::flushCaches();
        Cache::flush();

        $this->clean('/p', '198.51.100.7')->assertForbidden()->assertHeaderMissing('Retry-After');
    }

    /** @return array<string, array{0: string, 1: ?string}> */
    public static function addresses(): array
    {
        return [
            'an ipv4 address' => ['203.0.113.9', '203.0.113.9'],
            'a /32 is the address' => ['203.0.113.9/32', '203.0.113.9'],
            'host bits are cleared' => ['198.51.100.77/24', '198.51.100.0/24'],
            'an ipv6 address is its /64' => ['2606:2800:220:1:aaaa::3', '2606:2800:220:1::/64'],
            'an ipv6 /64' => ['2606:2800:220:1::/64', '2606:2800:220:1::/64'],
            'a narrower ipv4 range' => ['198.51.100.128/25', '198.51.100.128/25'],
            'not an address' => ['not-an-ip', null],
            'a mask that is not a number' => ['198.51.100.0/abc', null],
            'a mask out of range' => ['198.51.100.0/33', null],
            'the whole internet' => ['0.0.0.0/0', null],
            'a /1' => ['128.0.0.0/1', null],
            'a /7' => ['10.0.0.0/7', null],
            'a /8 is the widest allowed' => ['10.0.0.0/8', '10.0.0.0/8'],
            'an ipv6 /16' => ['2000::/16', null],
            'an ipv6 /32 is the widest allowed' => ['2606:2800::/32', '2606:2800::/32'],
            'empty' => ['', null],
        ];
    }

    #[Test]
    #[DataProvider('addresses')]
    public function addresses_are_normalised_and_absurdly_wide_ranges_are_refused(string $input, ?string $expected): void
    {
        $this->assertSame($expected, BanStore::normalise($input));
    }

    #[Test]
    public function lifting_a_ban_accepts_any_width_so_a_mistake_can_always_be_undone(): void
    {
        $this->assertSame('0.0.0.0/0', BanStore::normalise('0.0.0.0/0', true));
    }

    #[Test]
    public function the_store_refuses_to_ban_a_range_that_is_a_mistake(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->bans()->ban('0.0.0.0/0', now()->addDay(), 'oops', 'manual');
    }

    // ── lifting ───────────────────────────────────────────────────────────

    #[Test]
    public function lifting_a_ban_takes_effect_at_once_and_keeps_the_history(): void
    {
        $this->offend(self::CLIENT);
        $this->clean('/p', self::CLIENT)->assertForbidden();

        $this->assertSame(1, $this->bans()->unban(self::CLIENT));

        $this->clean('/p', self::CLIENT)->assertOk();
        $this->assertCount(1, $this->banRows(), 'the row is kept: the next ban is longer for it');
        $this->assertSame(1, $this->bans()->priorBans(self::CLIENT));
        $this->assertSame(0, $this->bans()->unban(self::CLIENT), 'nothing left to lift');
    }

    #[Test]
    public function a_ban_made_here_is_effective_here_at_once(): void
    {
        $this->clean('/p', '198.51.100.9')->assertOk();

        $this->bans()->ban('198.51.100.9', now()->addHour(), 'x', 'manual');

        $this->clean('/p', '198.51.100.9')->assertForbidden();
    }

    // ── when the ban list cannot be read ──────────────────────────────────

    #[Test]
    public function an_unreadable_ban_list_uses_the_last_one_that_could_be_read(): void
    {
        $this->bans()->ban('198.51.100.9', now()->addHour(), 'x', 'manual');
        $this->clean('/p', '198.51.100.9')->assertForbidden();

        // The database goes away, and the snapshot is due to be refreshed.
        Cache::flush();
        $this->travel(10)->seconds();
        config(['database.default' => 'no-such-connection']);
        Log::spy();

        $this->clean('/p', '198.51.100.9')->assertForbidden();

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'last list that could be read'))->once();
    }

    #[Test]
    public function an_unreadable_ban_list_with_no_history_bans_nobody(): void
    {
        BanStore::flushCaches();
        Cache::flush();
        config(['database.default' => 'no-such-connection']);
        Log::spy();

        $this->clean('/p', '198.51.100.9')->assertOk();

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'nobody is banned'))->once();
    }

    #[Test]
    public function a_missing_ban_table_means_no_bans_not_an_error(): void
    {
        DB::statement('drop table threat_bans');
        BanStore::flushCaches();
        Cache::flush();

        $this->clean('/p', self::CLIENT)->assertOk();
        $this->assertSame(0, $this->bans()->activeCount());
    }

    #[Test]
    public function expired_bans_are_not_in_force_whatever_the_cache_says(): void
    {
        $this->bans()->ban('198.51.100.9', now()->addMinute(), 'x', 'manual');
        $this->clean('/p', '198.51.100.9')->assertForbidden();

        $this->travel(2)->minutes();

        // The snapshot still lists it; its expiry is what ends it.
        $this->clean('/p', '198.51.100.9')->assertOk();
    }

    #[Test]
    public function the_decision_object_reports_the_difference_between_exceeding_and_blocking(): void
    {
        $decision = new Decision(8, [110001], 5, 'r', [], 0);

        $this->assertTrue($decision->exceedsThreshold());
        $this->assertFalse($decision->shouldBlock());
        $this->assertTrue((new Decision(8, [], 5, 'r'))->shouldBlock(), 'with no separate block score, the score is it');
    }
}
