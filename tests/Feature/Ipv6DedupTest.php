<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;

/**
 * One IPv6 subscriber owns a /64 and can use a new address for every request.
 * Deduplicated by full address, each request was a new row: one attacker could
 * make the log write once per request.
 */
class Ipv6DedupTest extends FirewallTestCase
{
    private function attackFrom(string $ip): void
    {
        $this->call('GET', '/p?q=' . urlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => $ip]);
    }

    private function unionRows(): int
    {
        return DB::table('threat_logs')->where('type', 'like', '%UNION%')->count();
    }

    protected function setUp(): void
    {
        parent::setUp();

        config(['threat-detection.firewall.mode' => 'monitor']);
    }

    #[Test]
    public function addresses_rotated_within_one_slash_64_are_one_client_for_the_log(): void
    {
        foreach (range(1, 20) as $i) {
            $this->attackFrom('2001:db8:1:2::' . dechex($i));
        }

        $this->assertSame(1, $this->unionRows());
    }

    #[Test]
    public function different_slash_64s_are_different_clients(): void
    {
        $this->attackFrom('2001:db8:1:2::1');
        $this->attackFrom('2001:db8:1:3::1');

        $this->assertSame(2, $this->unionRows());
    }

    #[Test]
    public function ipv4_is_unchanged(): void
    {
        $this->attackFrom('198.51.100.1');
        $this->attackFrom('198.51.100.1');
        $this->attackFrom('198.51.100.2');

        $this->assertSame(2, $this->unionRows());
    }

    #[Test]
    public function the_row_keeps_the_full_address_that_was_seen_first(): void
    {
        $this->attackFrom('2001:db8:1:2::abcd');

        $this->assertSame('2001:db8:1:2::abcd', DB::table('threat_logs')->value('ip_address'));
    }
}
