<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Credentials that percent-encoding hides in a URL.
 *
 * The url column was searched for `password=…` as it arrived, so a password one
 * level down (JSON in a parameter, a redirect target with its own query) was
 * masked in the payload, which is decoded, and kept in the url beside it.
 */
class UrlCredentialTest extends FirewallTestCase
{
    private const SECRET = 'hunter2SECRET';

    /** @return array<string, array{0: string}> the query, before the attack is added to it */
    public static function queries(): array
    {
        $json = '{"user":"ann","password":"' . self::SECRET . '"}';

        return [
            'a plain parameter' => ['password=' . self::SECRET],
            'JSON in a parameter' => ['data=' . rawurlencode($json)],
            'JSON with spaces as plus signs' => ['data=' . urlencode('{"password" : "' . self::SECRET . '"}')],
            'JSON cut off' => ['data=' . rawurlencode('{"password":"' . self::SECRET)],
            'JSON in JSON' => ['data=' . rawurlencode((string) json_encode(['inner' => $json]))],
            'JSON encoded twice' => ['data=' . rawurlencode(rawurlencode($json))],
            'JSON as the whole query' => [rawurlencode($json)],
            'XML in a parameter' => ['doc=' . rawurlencode('<login><password>' . self::SECRET . '</password></login>')],
            'a redirect target' => ['next=' . rawurlencode('/login?password=' . self::SECRET . '&x=1')],
            'a redirect target in a redirect target' => ['next=' . rawurlencode('/a?next=' . rawurlencode('/login?password=' . self::SECRET))],
            'JSON in a redirect target' => ['next=' . rawurlencode('/a?data=' . rawurlencode($json))],
            'a nested parameter' => ['user%5Bpassword%5D=' . self::SECRET],
            'a list under a listed name' => ['user%5Bpassword%5D%5B%5D=' . self::SECRET],
            'a percent-encoded name' => ['p%61ssword=' . self::SECRET],
        ];
    }

    #[Test]
    #[DataProvider('queries')]
    public function a_credential_is_masked_in_the_url_and_the_attack_is_kept(string $query): void
    {
        $this->call('GET', "/p?{$query}&q=" . rawurlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertForbidden();

        $rows = $this->rows();
        $this->assertNotEmpty($rows);

        foreach ($rows as $row) {
            $this->assertStringNotContainsString(self::SECRET, urldecode(urldecode(urldecode($row->url))));
            $this->assertStringNotContainsString(self::SECRET, (string) $row->payload);
            $this->assertStringContainsString('[REDACTED]', $row->url, 'an operator can see that something was there');
            $this->assertStringContainsString('UNION', $row->url);
        }
    }

    #[Test]
    public function it_is_masked_in_a_referer_that_is_stored(): void
    {
        $referer = 'https://shop.example/x?data=' . rawurlencode('{"password":"' . self::SECRET . '"}') . '&q=' . rawurlencode(self::UNION);

        $this->call('GET', '/p', [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_REFERER' => $referer]);

        $payloads = implode("\n", array_map(static fn (object $row): string => (string) $row->payload, $this->rows()));

        $this->assertStringContainsString('REFERER', $payloads);
        $this->assertStringNotContainsString(self::SECRET, $payloads);
    }

    #[Test]
    public function json_sent_as_a_form_is_masked(): void
    {
        $body = '{"user":"ann","password":"' . self::SECRET . '"}';
        parse_str($body, $form);

        $this->call('POST', '/p?q=' . rawurlencode(self::UNION), $form, [], [], ['REMOTE_ADDR' => self::CLIENT], $body);

        $this->assertStringContainsString('ann', (string) $this->rows()[0]->payload);
        $this->assertStringNotContainsString(self::SECRET, (string) $this->rows()[0]->payload);
    }

    #[Test]
    public function it_is_masked_in_the_row_of_a_rate_limit(): void
    {
        config(['threat-detection.limits.policies' => ['p' => ['limit' => 1, 'per' => 60, 'by' => 'ip']]]);

        foreach (range(1, 2) as $ignored) {
            $this->call('GET', '/p?data=' . rawurlencode('{"password":"' . self::SECRET . '"}'), [], [], [], ['REMOTE_ADDR' => self::CLIENT]);
        }

        $this->assertCount(1, $this->rows());
        $this->assertStringNotContainsString(self::SECRET, $this->rows()[0]->url);
    }

    #[Test]
    public function a_url_without_a_credential_is_stored_as_it_was_sent(): void
    {
        $query = 'data=%7B%22name%22%3A%22ann%22%7D&next=%2Fa%3Fpage%3D2&password_hint=dog&q=' . rawurlencode(self::UNION);

        $this->call('GET', "/p?{$query}", [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $this->assertStringEndsWith("?{$query}", $this->rows()[0]->url);
    }

    #[Test]
    public function nothing_is_masked_when_redaction_is_off(): void
    {
        config(['threat-detection.redact.enabled' => false]);

        $this->call('GET', '/p?data=' . rawurlencode('{"password":"' . self::SECRET . '"}') . '&q=' . rawurlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $this->assertStringContainsString(self::SECRET, $this->rows()[0]->url);
    }

    #[Test]
    public function a_hostile_query_is_masked_in_reasonable_time(): void
    {
        $queries = [
            str_repeat('a&', 4000),
            str_repeat('password[]=x&', 600),
            'data=' . str_repeat('%25', 2600),
            'next=' . str_repeat('%3Fpassword', 700),
            'data=' . rawurlencode(str_repeat('{"password":', 200)),
        ];

        foreach ($queries as $query) {
            $start = microtime(true);
            $this->call('GET', "/p?{$query}&q=" . rawurlencode(self::UNION), [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

            $this->assertLessThan(1.0, microtime(true) - $start, substr($query, 0, 30));
        }
    }
}
