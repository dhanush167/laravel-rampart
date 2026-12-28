<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\Test;

/**
 * Each PHP worker keeps its own copy of the ban list for a few seconds, so after
 * one worker bans an address the others keep striking it. Calling the escalator
 * directly, past the ban check, is what those workers do.
 */
class DuplicateBansTest extends FirewallTestCase
{
    private function strike(string $ip, int $times): int
    {
        $made = 0;

        for ($i = 0; $i < $times; $i++) {
            if ($this->app->make(Escalator::class)->strikeFor($ip, [110001], "r{$i}") !== null) {
                $made++;
            }
        }

        return $made;
    }

    #[Test]
    public function an_address_that_is_already_banned_is_not_banned_again(): void
    {
        $this->assertSame(1, $this->strike('198.51.100.7', 60));
        $this->assertSame(1, DB::table('threat_bans')->where('address', '198.51.100.7')->count());
    }

    #[Test]
    public function repeats_do_not_double_the_next_ban(): void
    {
        $this->strike('198.51.100.7', 60);

        $expires = Carbon::parse(DB::table('threat_bans')->where('address', '198.51.100.7')->value('expires_at'));

        $this->assertLessThanOrEqual(900, now()->diffInSeconds($expires), 'a first ban was escalated as though it were a repeat');
    }

    #[Test]
    public function one_attacker_cannot_use_up_the_breaker_for_everybody(): void
    {
        $this->strike('198.51.100.7', 200);

        $this->assertSame(1, $this->strike('198.51.100.8', 3), 'a second attacker could not be banned');
    }

    #[Test]
    public function one_ban_is_one_alert(): void
    {
        Event::fake([IpBanned::class]);

        $this->strike('198.51.100.7', 30);

        Event::assertDispatchedTimes(IpBanned::class, 1);
    }

    #[Test]
    public function a_worker_that_loses_the_race_for_an_address_does_not_ban_it(): void
    {
        // Another worker claimed the address an instant ago and has not written its row yet.
        CounterStoreFactory::resolve()?->hit('ban-claim:198.51.100.7', 10);

        $this->assertNull($this->app->make(Escalator::class)->banNow('198.51.100.7', [110001], 'b', 'x'));
        $this->assertSame(0, DB::table('threat_bans')->count());
    }

    /**
     * A worker that read the ban list just before the ban was written can put
     * that stale list back into the shared cache, where it lasts 30 seconds:
     * longer than the claim.
     */
    #[Test]
    public function a_ban_list_that_stays_stale_longer_than_the_claim_does_not_cause_a_second_ban(): void
    {
        $this->strike('198.51.100.7', 3);

        Carbon::setTestNow(now()->addSeconds(20));

        try {
            $this->assertSame(0, $this->strike('198.51.100.7', 5));
        } finally {
            Carbon::setTestNow();
        }

        $this->assertSame(1, DB::table('threat_bans')->where('address', '198.51.100.7')->count());
    }

    #[Test]
    public function a_lifted_ban_can_be_made_again_once_the_claim_has_passed(): void
    {
        $this->strike('198.51.100.7', 3);
        $this->app->make(BanStore::class)->unban('198.51.100.7');

        Carbon::setTestNow(now()->addSeconds(11));

        try {
            $this->assertNotNull($this->app->make(Escalator::class)->banNow('198.51.100.7', [110001], 'again', 'x'));
        } finally {
            Carbon::setTestNow();
        }
    }
}
