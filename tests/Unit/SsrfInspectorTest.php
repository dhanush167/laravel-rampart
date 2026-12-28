<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Detection\SsrfInspector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

class SsrfInspectorTest extends TestCase
{
    /** @return array<string, array{0: string, 1: bool}> */
    public static function urls(): array
    {
        return [
            // Disguised internal addresses: reported.
            'decimal metadata service' => ['http://2852039166/latest/meta-data/', true],
            'decimal loopback' => ['http://2130706433/', true],
            'hex loopback' => ['http://0x7f000001/', true],
            'hex in parts' => ['http://0x7f.0x0.0x0.0x1/', true],
            'octal loopback' => ['http://0177.0.0.1/', true],
            'three-part loopback' => ['http://127.0.1/', true],
            'two-part loopback' => ['http://127.1/', true],
            'octal private' => ['http://012.0.0.1/', true],
            'decimal private 10/8' => ['http://167772161/', true],
            'decimal private 192.168' => ['http://3232235777/', true],
            'ipv4-mapped loopback' => ['http://[::ffff:7f00:1]/', true],
            'ipv4-mapped dotted metadata' => ['http://[::ffff:169.254.169.254]/', true],
            'unique local ipv6' => ['http://[fd00::1]/', true],
            'link-local ipv6' => ['http://[fe80::1]/', true],
            'unspecified ipv6' => ['http://[::]/', true],
            'userinfo hides the real host' => ['http://google.com@2130706433/', true],
            'with a port' => ['http://0x7f000001:8080/admin', true],
            'percent-encoded url' => [rawurlencode('http://2130706433/'), true],
            'carrier-grade nat' => ['http://1681915905/', true],

            // Left to the patterns: the plain spelling is not reported twice.
            'plain loopback' => ['http://127.0.0.1/', false],
            'plain metadata' => ['http://169.254.169.254/', false],
            'ipv6 loopback' => ['http://[::1]/', false],
            'localhost' => ['http://localhost/', false],

            // Not internal, or not an address: quiet.
            'a public decimal address' => ['http://134744072/', false],
            'a public hex address' => ['http://0x08080808/', false],
            'a public ipv6' => ['http://[2001:4860:4860::8888]/', false],
            'a public ipv4-mapped' => ['http://[::ffff:8.8.8.8]/', false],
            'a hostname with digits' => ['http://shop2.example.com/', false],
            'a numeric-looking subdomain' => ['http://1234.example.com/', false],
            'a plain public ip' => ['http://203.0.113.9/health', false],
            'no scheme' => ['2130706433', false],
            'an out-of-range part' => ['http://256.1.1.1.1/', false],
            'an overflowing single number' => ['http://99999999999/', false],
            'an invalid octal' => ['http://089.0.0.1/', false],
            'a number in the path only' => ['https://example.com/2130706433', false],
            'a number in the query only' => ['https://example.com/?next=2130706433', false],
        ];
    }

    #[Test]
    #[DataProvider('urls')]
    public function it_reads_the_host_the_way_a_client_would(string $url, bool $reported): void
    {
        $findings = (new SsrfInspector)->inspect(['query' => ['target' => $url]]);

        $this->assertSame($reported, $findings !== [], $url);

        if ($reported) {
            $this->assertSame([SsrfInspector::LABEL, 'medium', 'ssrf'], $findings[0]);
        }
    }

    #[Test]
    public function it_finds_a_url_inside_a_longer_value_and_deep_in_a_body(): void
    {
        $findings = (new SsrfInspector)->inspect([
            'body' => ['webhooks' => [['name' => 'x', 'callback' => 'please fetch http://0x7f000001/admin now']]],
        ]);

        $this->assertNotSame([], $findings);
    }

    #[Test]
    public function it_stops_after_a_bounded_number_of_values(): void
    {
        $values = array_fill(0, 500, 'plain text');
        $values[] = 'http://2130706433/';

        $this->assertSame([], (new SsrfInspector)->inspect(['query' => $values]));
    }

    #[Test]
    public function it_ignores_headers_and_other_parts(): void
    {
        $this->assertSame([], (new SsrfInspector)->inspect(['headers' => ['x-callback' => 'http://2130706433/']]));
    }
}
