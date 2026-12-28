<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Detection\PayloadBuilder;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class ClientIpResolverTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['cache.default' => 'array', 'threat-detection.proxy.cloudflare.enabled' => true]);
    }

    private function request(string $peer, array $headers = []): Request
    {
        $server = ['REMOTE_ADDR' => $peer];

        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }

        return Request::create('/', 'GET', [], [], [], $server);
    }

    #[Test]
    public function the_header_is_believed_when_the_connection_comes_from_cloudflare(): void
    {
        $ip = (new ClientIpResolver)->resolve($this->request('173.245.48.10', ['CF-Connecting-IP' => '203.0.113.7']));

        $this->assertSame('203.0.113.7', $ip);
    }

    #[Test]
    public function the_header_is_ignored_when_the_connection_does_not_come_from_cloudflare(): void
    {
        $ip = (new ClientIpResolver)->resolve($this->request('198.51.100.20', ['CF-Connecting-IP' => '203.0.113.7']));

        $this->assertSame('198.51.100.20', $ip);
    }

    #[Test]
    public function a_spoofed_header_cannot_borrow_a_whitelisted_address(): void
    {
        config(['threat-detection.whitelisted_ips' => ['203.0.113.7']]);

        $request = $this->request('198.51.100.20', ['CF-Connecting-IP' => '203.0.113.7']);

        $this->assertFalse(app('threat-detection')->isWhitelisted(app('threat-detection')->clientIp($request)));
    }

    #[Test]
    public function an_invalid_header_from_cloudflare_falls_back_to_the_connection(): void
    {
        $ip = (new ClientIpResolver)->resolve($this->request('173.245.48.10', ['CF-Connecting-IP' => 'not-an-ip']));

        $this->assertSame('173.245.48.10', $ip);
    }

    #[Test]
    public function a_cloudflare_connection_without_the_header_falls_back_to_the_connection(): void
    {
        $this->assertSame('104.16.0.1', (new ClientIpResolver)->resolve($this->request('104.16.0.1')));
    }

    #[Test]
    public function an_ipv6_cloudflare_edge_is_recognised(): void
    {
        $ip = (new ClientIpResolver)->resolve($this->request('2606:4700::1', ['CF-Connecting-IP' => '2001:db8::5']));

        $this->assertSame('2001:db8::5', $ip);
    }

    #[Test]
    public function the_behaviour_can_be_switched_off(): void
    {
        config(['threat-detection.proxy.cloudflare.enabled' => false]);

        $ip = (new ClientIpResolver)->resolve($this->request('173.245.48.10', ['CF-Connecting-IP' => '203.0.113.7']));

        $this->assertSame('173.245.48.10', $ip);
    }

    #[Test]
    public function the_header_is_not_used_unless_the_operator_says_the_site_is_behind_cloudflare(): void
    {
        $shipped = require __DIR__ . '/../../config/threat-detection.php';
        $this->assertFalse($shipped['proxy']['cloudflare']['enabled'], 'a Cloudflare Worker can send any address, so this has to be asked for');

        // A configuration published before the setting existed has no opinion either.
        config(['threat-detection.proxy.cloudflare' => []]);
        Log::spy();

        $resolver = new ClientIpResolver;
        $request = $this->request('173.245.48.10', ['CF-Connecting-IP' => '203.0.113.7']);

        $this->assertSame('173.245.48.10', $resolver->resolve($request));
        $resolver->resolve($request);

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'THREAT_DETECTION_CLOUDFLARE is not on'))->once();
    }

    /** @return array<string, array{0: array<string, string>, 1: string}> */
    public static function zoneSecrets(): array
    {
        $claim = ['CF-Connecting-IP' => '203.0.113.7', 'X-Forwarded-For' => '203.0.113.7'];

        return [
            'the secret is right' => [$claim + ['X-Origin-Verify' => 's3cret-value'], '203.0.113.7'],
            'the secret is missing, as from a stranger\'s Worker' => [$claim, '173.245.48.10'],
            'the secret is wrong' => [$claim + ['X-Origin-Verify' => 's3cret-valu'], '173.245.48.10'],
            'no header claims an address but X-Forwarded-For does' => [['X-Forwarded-For' => '203.0.113.7'], '173.245.48.10'],
        ];
    }

    /** @param  array<string, string>  $headers */
    #[Test]
    #[DataProvider('zoneSecrets')]
    public function with_a_secret_only_requests_through_the_operators_own_zone_are_believed(array $headers, string $expected): void
    {
        config(['threat-detection.proxy.cloudflare.secret' => 's3cret-value']);
        Request::setTrustedProxies(['173.245.48.0/20'], Request::HEADER_X_FORWARDED_FOR);

        try {
            $this->assertSame($expected, (new ClientIpResolver)->resolve($this->request('173.245.48.10', $headers)));
        } finally {
            Request::setTrustedProxies([], 0);
        }
    }

    #[Test]
    public function the_zone_secret_is_never_scanned_or_stored(): void
    {
        config(['threat-detection.proxy.cloudflare.secret' => 's3cret-value', 'threat-detection.proxy.cloudflare.secret_header' => 'X-My-Proof']);

        $payload = (new PayloadBuilder)->build($this->request('173.245.48.10', ['X-My-Proof' => 's3cret-value', 'X-Other' => 'kept']));

        $this->assertStringNotContainsString('s3cret-value', (string) json_encode([$payload->segments, $payload->data]));
        $this->assertStringContainsString('kept', $payload->segments['headers']);
    }

    #[Test]
    public function the_application_can_supply_its_own_ranges(): void
    {
        config(['threat-detection.proxy.cloudflare.ranges' => ['192.0.2.0/24']]);

        $resolver = new ClientIpResolver;

        $this->assertSame('203.0.113.7', $resolver->resolve($this->request('192.0.2.9', ['CF-Connecting-IP' => '203.0.113.7'])));
        $this->assertSame('173.245.48.10', $resolver->resolve($this->request('173.245.48.10', ['CF-Connecting-IP' => '203.0.113.7'])));
        $this->assertNull($resolver->bundledListDate());
    }

    #[Test]
    public function the_bundled_list_carries_the_date_it_was_checked(): void
    {
        $this->assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2}$/', (string) (new ClientIpResolver)->bundledListDate());
    }

    /** @return array<string, array{0: string, 1: string}> */
    public static function actorKeys(): array
    {
        return [
            'ipv4 is the address' => ['203.0.113.9', '203.0.113.9'],
            'ipv6 collapses to its /64' => ['2001:db8:1:2:aaaa:bbbb:cccc:dddd', '2001:db8:1:2::/64'],
            'two addresses in one /64 share a key' => ['2001:db8:1:2:1::1', '2001:db8:1:2::/64'],
            'ipv4-mapped ipv6 is the ipv4 address' => ['::ffff:203.0.113.9', '203.0.113.9'],
            'garbage is left alone' => ['not-an-ip', 'not-an-ip'],
        ];
    }

    #[Test]
    #[DataProvider('actorKeys')]
    public function actors_are_counted_by_network_not_by_single_ipv6_address(string $ip, string $expected): void
    {
        $this->assertSame($expected, ClientIpResolver::actorKey($ip));
    }

    #[Test]
    public function a_conflicting_forwarded_header_still_names_the_connection(): void
    {
        $request = $this->request('198.51.100.20', ['X-Forwarded-For' => '203.0.113.7', 'Forwarded' => 'for=192.0.2.1']);
        Request::setTrustedProxies(['198.51.100.20'], Request::HEADER_X_FORWARDED_FOR | Request::HEADER_FORWARDED);

        try {
            $this->assertNotSame('', (new ClientIpResolver)->resolve($request));
        } finally {
            Request::setTrustedProxies([], 0);
        }
    }
}
