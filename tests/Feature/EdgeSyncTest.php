<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Edge\CloudflareList;
use Dhanush167\ThreatDetection\Edge\EdgeException;
use Dhanush167\ThreatDetection\Edge\EdgeSync;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\Test;

class EdgeSyncTest extends FirewallTestCase
{
    private const TOKEN = 'cf_token_THIS_MUST_NOT_LEAK';

    private const ACCOUNT = '0123456789abcdef0123456789abcdef';

    private const LIST = 'fedcba9876543210fedcba9876543210';

    private const ITEMS = 'https://api.cloudflare.com/client/v4/accounts/' . self::ACCOUNT . '/rules/lists/' . self::LIST . '/items';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'threat-detection.edge.cloudflare.sync' => true,
            'threat-detection.edge.cloudflare.token' => self::TOKEN,
            'threat-detection.edge.cloudflare.account_id' => self::ACCOUNT,
            'threat-detection.edge.cloudflare.list_id' => self::LIST,
        ]);
    }

    private function ban(string $address, ?\DateTimeInterface $until = null, string $source = 'auto'): void
    {
        $this->app->make(BanStore::class)->ban($address, $until, 'test', $source);
    }

    private function sync(): EdgeSync
    {
        return $this->app->make(EdgeSync::class);
    }

    /** @param array<int, array{id: string, ip: string, comment?: string}> $items */
    private function listing(array $items, ?string $after = null): PromiseInterface
    {
        return Http::response([
            'success' => true,
            'errors' => [],
            'result' => array_map(fn (array $i) => $i + ['comment' => ''], $items),
            'result_info' => ['cursors' => $after === null ? [] : ['after' => $after]],
        ]);
    }

    private function accepted(): PromiseInterface
    {
        return Http::response(['success' => true, 'errors' => [], 'result' => ['operation_id' => 'op1']]);
    }

    /** @return array<int, Request> */
    private function writes(): array
    {
        return Http::recorded(fn (Request $r) => $r->method() !== 'GET')->map(fn (array $pair) => $pair[0])->values()->all();
    }

    private function owned(string $id, string $ip): array
    {
        return ['id' => $id, 'ip' => $ip, 'comment' => 'threat-detection: automatic ban 2026-01-01'];
    }

    // ── what is wanted ─────────────────────────────────────────────────────

    #[Test]
    public function only_long_bans_are_wanted(): void
    {
        $this->ban('198.51.100.1', now()->addDays(2));
        $this->ban('198.51.100.2', now()->addMinutes(10));
        $this->ban('198.51.100.3', null);

        $wanted = array_keys($this->sync()->desired());

        $this->assertEqualsCanonicalizing(['198.51.100.1', '198.51.100.3'], $wanted);
    }

    #[Test]
    public function an_expired_ban_is_not_wanted(): void
    {
        $this->ban('198.51.100.1', now()->addDays(2));
        DB::table('threat_bans')->update(['expires_at' => now()->subMinute()]);

        $this->assertSame([], $this->sync()->desired());
    }

    #[Test]
    public function addresses_that_must_not_reach_the_edge_are_never_wanted(): void
    {
        // Private, reserved, a Cloudflare edge address, and a range that holds one.
        foreach (['10.1.2.3', '192.168.1.1', '127.0.0.1', '173.245.48.1', '173.245.48.0/20', '173.245.0.0/16'] as $address) {
            DB::table('threat_bans')->insert(['address' => $address, 'source' => 'manual', 'expires_at' => null, 'created_at' => now(), 'updated_at' => now()]);
        }
        $this->ban('198.51.100.1', null);

        $this->assertSame(['198.51.100.1'], array_keys($this->sync()->desired()));
    }

    #[Test]
    public function the_list_is_capped_and_permanent_bans_are_kept_first(): void
    {
        config(['threat-detection.edge.cloudflare.max_items' => 2]);

        $this->ban('198.51.100.1', now()->addDays(2));
        $this->ban('198.51.100.2', now()->addDays(2));
        $this->ban('198.51.100.3', null);

        $wanted = array_keys($this->sync()->desired());

        $this->assertCount(2, $wanted);
        $this->assertContains('198.51.100.3', $wanted, 'a permanent ban lost its place to a temporary one');
    }

    #[Test]
    public function a_comment_says_who_added_it_and_nothing_about_why(): void
    {
        $this->ban('198.51.100.1', null, 'manual');

        $comment = $this->sync()->desired()['198.51.100.1'];

        $this->assertStringStartsWith('threat-detection: manual ban ', $comment);
        $this->assertStringNotContainsString('test', str_replace('threat-detection', '', $comment));
    }

    // ── the plan ───────────────────────────────────────────────────────────

    #[Test]
    public function the_plan_adds_what_is_missing_and_removes_what_it_owns_that_is_no_longer_wanted(): void
    {
        $desired = ['198.51.100.1' => 'threat-detection: automatic ban x', '198.51.100.2' => 'threat-detection: automatic ban x'];
        $current = [$this->owned('a1', '198.51.100.1'), $this->owned('a9', '198.51.100.9')];

        $plan = $this->sync()->plan($current, $desired);

        $this->assertSame(['198.51.100.2'], array_keys($plan['add']));
        $this->assertSame(['a9' => '198.51.100.9'], $plan['remove']);
    }

    #[Test]
    public function an_entry_someone_else_added_is_never_removed_and_never_duplicated(): void
    {
        $desired = ['198.51.100.1' => 'threat-detection: automatic ban x'];
        $current = [
            ['id' => 'f1', 'ip' => '203.0.113.5', 'comment' => 'blocked by Dana, ticket 4411'],
            ['id' => 'f2', 'ip' => '198.51.100.1', 'comment' => 'also blocked by hand'],
            ['id' => 'f3', 'ip' => '203.0.113.6', 'comment' => ''],
        ];

        $plan = $this->sync()->plan($current, $desired);

        $this->assertSame([], $plan['remove'], 'removed something it did not add');
        $this->assertSame([], $plan['add'], 'added an address that was already on the list');
        $this->assertSame(3, $plan['foreign']);
    }

    #[Test]
    public function a_comment_that_merely_mentions_the_name_is_not_ownership(): void
    {
        $plan = $this->sync()->plan([['id' => 'x', 'ip' => '203.0.113.5', 'comment' => 'not threat-detection, mine']], []);

        $this->assertSame([], $plan['remove']);
    }

    #[Test]
    public function addresses_are_compared_in_their_normal_form(): void
    {
        $desired = ['2001:db8:1:2::/64' => 'threat-detection: automatic ban x', '198.51.100.0/24' => 'threat-detection: automatic ban x'];
        $current = [$this->owned('a', '2001:0db8:0001:0002:0000:0000:0000:0000/64'), $this->owned('b', '198.51.100.77/24')];

        $plan = $this->sync()->plan($current, $desired);

        $this->assertSame([], $plan['add']);
        $this->assertSame([], $plan['remove']);
    }

    #[Test]
    public function an_entry_listed_twice_is_removed_once(): void
    {
        $plan = $this->sync()->plan([$this->owned('a', '198.51.100.1'), $this->owned('b', '198.51.100.1')], ['198.51.100.1' => 'threat-detection: automatic ban x']);

        $this->assertCount(1, $plan['remove']);
    }

    // ── talking to Cloudflare ──────────────────────────────────────────────

    #[Test]
    public function it_reads_every_page_and_sends_the_token_only_as_a_header(): void
    {
        Http::fake([
            self::ITEMS . '?per_page=500' => $this->listing([$this->owned('a', '198.51.100.1')], 'cursor-2'),
            self::ITEMS . '?per_page=500&cursor=cursor-2' => $this->listing([$this->owned('b', '198.51.100.2')]),
        ]);

        $items = $this->sync()->client()->items();

        $this->assertSame(['a', 'b'], array_column($items, 'id'));

        Http::assertSent(fn (Request $r) => $r->hasHeader('Authorization', 'Bearer ' . self::TOKEN) && !str_contains($r->url(), self::TOKEN));
    }

    #[Test]
    public function a_run_with_nothing_to_do_changes_nothing(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '*' => $this->listing([$this->owned('a', '198.51.100.1')])]);

        $result = $this->sync()->run();

        $this->assertSame('already in sync', $result['note']);
        $this->assertSame([], $this->writes());
    }

    #[Test]
    public function new_bans_are_added_as_a_bare_array_of_entries(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing([]), self::ITEMS => $this->accepted()]);

        $result = $this->sync()->run();

        $this->assertSame(1, $result['added']);
        $writes = $this->writes();
        $this->assertCount(1, $writes);
        $this->assertSame('POST', $writes[0]->method());

        $body = json_decode($writes[0]->body(), true);
        $this->assertSame([['ip' => '198.51.100.1', 'comment' => $body[0]['comment']]], $body);
        $this->assertStringStartsWith('threat-detection', $body[0]['comment']);
    }

    #[Test]
    public function lifted_bans_are_removed_by_id_and_removal_comes_before_addition(): void
    {
        $this->ban('198.51.100.2', null);
        Http::fake([
            self::ITEMS . '?per_page=500' => $this->listing([$this->owned('gone', '198.51.100.1')]),
            self::ITEMS => $this->accepted(),
        ]);

        $result = $this->sync()->run();

        $this->assertSame(1, $result['removed']);
        $this->assertSame(0, $result['added']);
        $this->assertSame(1, $result['pending'], 'the addition waits for the next run: Cloudflare runs one change at a time');

        $writes = $this->writes();
        $this->assertCount(1, $writes, 'two changes in one run would have been refused');
        $this->assertSame('DELETE', $writes[0]->method());
        $this->assertSame(['items' => [['id' => 'gone']]], json_decode($writes[0]->body(), true));
    }

    #[Test]
    public function a_run_does_at_most_five_hundred_entries(): void
    {
        $rows = [];

        for ($i = 0; $i < 600; $i++) {
            $rows[] = ['address' => '198.51.' . intdiv($i, 250) . '.' . ($i % 250 + 1), 'source' => 'auto', 'expires_at' => null, 'created_at' => now(), 'updated_at' => now()];
        }

        DB::table('threat_bans')->insert($rows);
        config(['threat-detection.edge.cloudflare.max_items' => 1000]);
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing([]), self::ITEMS => $this->accepted()]);

        $result = $this->sync()->run();

        $this->assertSame(500, $result['added']);
        $this->assertSame(100, $result['pending']);
        $this->assertCount(500, json_decode($this->writes()[0]->body(), true));
    }

    #[Test]
    public function a_dry_run_reads_and_never_writes(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing([$this->owned('gone', '198.51.100.9')])]);

        $result = $this->sync()->run(true);

        $this->assertSame(1, $result['removed']);
        $this->assertSame([], $this->writes());
        $this->assertNull($this->sync()->last(), 'a dry run was recorded as a real one');
    }

    // ── the guard ──────────────────────────────────────────────────────────

    private function ownedList(int $n): array
    {
        $items = [];

        for ($i = 1; $i <= $n; $i++) {
            $items[] = $this->owned("id{$i}", "198.51.100.{$i}");
        }

        return $items;
    }

    #[Test]
    public function it_will_not_remove_most_of_what_it_owns_in_one_go(): void
    {
        // No bans at all, as after a bad restore, and twelve entries on the list.
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing($this->ownedList(12)), self::ITEMS => $this->accepted()]);

        try {
            $this->sync()->run();
            $this->fail('twelve entries were removed because the ban table was empty');
        } catch (EdgeException $e) {
            $this->assertStringContainsString('Refusing to remove 12 of 12', $e->getMessage());
        }

        $this->assertSame([], $this->writes());
    }

    #[Test]
    public function force_overrides_the_guard(): void
    {
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing($this->ownedList(12)), self::ITEMS => $this->accepted()]);

        $this->assertSame(12, $this->sync()->run(false, true)['removed']);
    }

    #[Test]
    public function removing_a_minority_is_allowed(): void
    {
        for ($i = 1; $i <= 7; $i++) {
            $this->ban("198.51.100.{$i}", null);
        }

        Http::fake([self::ITEMS . '?per_page=500' => $this->listing($this->ownedList(10)), self::ITEMS => $this->accepted()]);

        $this->assertSame(3, $this->sync()->run()['removed']);
    }

    #[Test]
    public function a_handful_is_not_enough_entries_to_call_a_mass_removal(): void
    {
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing($this->ownedList(4)), self::ITEMS => $this->accepted()]);

        $this->assertSame(4, $this->sync()->run()['removed']);
    }

    // ── failure ────────────────────────────────────────────────────────────

    #[Test]
    public function a_change_refused_because_the_last_is_still_running_is_waiting_not_failing(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([
            self::ITEMS . '?per_page=500' => $this->listing([]),
            self::ITEMS => Http::response(['success' => false, 'errors' => [['code' => 10000, 'message' => 'A bulk operation is already pending for this account']]], 409),
        ]);

        $result = $this->sync()->run();

        $this->assertSame(0, $result['added']);
        $this->assertStringContainsString('still applying', $result['note']);
        $this->assertTrue($this->sync()->last()['ok'], 'a busy account was recorded as a failure');
    }

    #[Test]
    public function an_authorisation_failure_is_an_error_and_never_shows_the_token(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '*' => Http::response(['success' => false, 'errors' => [['code' => 10000, 'message' => 'Authentication error']]], 403)]);

        try {
            $this->sync()->run();
            $this->fail('a 403 was not an error');
        } catch (EdgeException $e) {
            $this->assertStringContainsString('403', $e->getMessage());
            $this->assertStringNotContainsString(self::TOKEN, $e->getMessage());
            $this->assertFalse($e->busy);
        }
    }

    #[Test]
    public function a_message_about_pending_is_not_busy_when_it_is_an_authorisation_error_on_a_write(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([
            self::ITEMS . '?per_page=500' => $this->listing([]),
            self::ITEMS => Http::response(['success' => false, 'errors' => [['message' => 'token pending approval']]], 403),
        ]);

        $this->expectException(EdgeException::class);

        $this->sync()->run();
    }

    #[Test]
    public function a_page_that_never_ends_stops(): void
    {
        Http::fake([self::ITEMS . '*' => $this->listing([], 'again')]);

        $this->expectException(EdgeException::class);

        $this->sync()->client()->items();
    }

    #[Test]
    public function an_account_or_list_id_that_could_alter_the_url_is_refused_before_any_request(): void
    {
        Http::fake();

        foreach (['../other', 'zz' . str_repeat('a', 30), self::ACCOUNT . '/x', '', str_repeat('a', 31)] as $bad) {
            try {
                new CloudflareList('tok', $bad, self::LIST);
                $this->fail("accepted account id '{$bad}'");
            } catch (EdgeException) {
                $this->assertTrue(true);
            }
        }

        Http::assertNothingSent();
    }

    #[Test]
    public function remove_all_takes_off_only_what_it_added_even_while_syncing_is_off(): void
    {
        config(['threat-detection.edge.cloudflare.sync' => false]);
        $this->ban('198.51.100.1', null);
        Http::fake([
            self::ITEMS . '?per_page=500' => $this->listing([
                ...$this->ownedList(12),
                ['id' => 'mine', 'ip' => '203.0.113.5', 'comment' => 'added by hand'],
            ]),
            self::ITEMS => $this->accepted(),
        ]);

        $this->artisan('threat-detection:edge-sync --remove-all')->expectsOutputToContain('removed 12')->assertExitCode(0);

        $deleted = json_decode($this->writes()[0]->body(), true)['items'];
        $this->assertCount(12, $deleted, 'remove-all was stopped by the mass-removal guard, or removed something it did not add');
        $this->assertNotContains(['id' => 'mine'], $deleted);
    }

    // ── the command ────────────────────────────────────────────────────────

    #[Test]
    public function the_command_says_what_is_missing(): void
    {
        config(['threat-detection.edge.cloudflare.token' => '']);

        $this->artisan('threat-detection:edge-sync')->expectsOutputToContain('Cloudflare is not configured')->assertExitCode(1);
    }

    #[Test]
    public function the_command_refuses_to_change_anything_while_syncing_is_off_but_allows_a_dry_run(): void
    {
        config(['threat-detection.edge.cloudflare.sync' => false]);
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '*' => $this->listing([])]);

        $this->artisan('threat-detection:edge-sync')->expectsOutputToContain('Syncing is off')->assertExitCode(1);
        $this->artisan('threat-detection:edge-sync --dry-run')->expectsOutputToContain('Added 1, removed 0')->assertExitCode(0);

        $this->assertSame([], $this->writes());
    }

    #[Test]
    public function the_command_records_success_for_the_doctor(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '?per_page=500' => $this->listing([]), self::ITEMS => $this->accepted()]);

        $this->artisan('threat-detection:edge-sync')->expectsOutputToContain('Added 1, removed 0')->assertExitCode(0);

        $this->assertTrue($this->sync()->last()['ok']);
    }

    #[Test]
    public function the_command_records_a_failure_for_the_doctor_without_the_token(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '*' => Http::response('boom ' . self::TOKEN, 500)]);

        $this->artisan('threat-detection:edge-sync')->assertExitCode(1);

        $last = $this->sync()->last();
        $this->assertFalse($last['ok']);
        $this->assertStringNotContainsString(self::TOKEN, $last['message']);
    }

    #[Test]
    public function a_connection_failure_is_reported_without_the_exception_text(): void
    {
        $this->ban('198.51.100.1', null);
        Http::fake([self::ITEMS . '*' => fn () => throw new ConnectionException('cURL error 6 for ' . self::ITEMS . ' ' . self::TOKEN)]);

        $this->artisan('threat-detection:edge-sync')->expectsOutputToContain('The Cloudflare sync failed')->assertExitCode(1);

        $this->assertStringNotContainsString(self::TOKEN, $this->sync()->last()['message']);
    }
}
