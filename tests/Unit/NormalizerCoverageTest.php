<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Detection\Normalizer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

class NormalizerCoverageTest extends TestCase
{
    /** @return array<string, array{0: string, 1: string}> */
    public static function decodings(): array
    {
        return [
            'mysql versioned comment keeps its keyword' => ["1' /*!50000UNION*/ /*!50000SELECT*/ x", "1' UNION SELECT x"],
            'mysql comment without a version' => ['/*!UNION*/ SELECT', 'UNION SELECT'],
            'an ordinary comment is still removed' => ['UNION/**/SELECT', 'UNION SELECT'],
            'an optimiser hint is removed' => ['SELECT /*+ INDEX(t) */ 1', 'SELECT 1'],
            'fullwidth angle brackets as a json escape' => ['\\uff1cscript\\uff1e', '<script>'],
            'fullwidth letters' => ['\\uff55\\uff4e\\uff49\\uff4f\\uff4e', 'union'],
            'fullwidth as raw utf-8' => ["\u{FF1C}script\u{FF1E}", '<script>'],
            'a non-ascii letter is left alone' => ['caf\\u00e9', 'caf\\u00e9'],
            'overlong slash after a decode' => ['..%c0%af..', '../..'],
            'overlong dot' => ['%c0%ae%c0%ae/', '../'],
            'double encoded overlong' => ['%25c0%25af', '/'],
            'a windows path keeps its backslashes' => ['..\\\\temp\\\\new', '..\\\\temp\\\\new'],
        ];
    }

    #[Test]
    #[DataProvider('decodings')]
    public function it_decodes_what_a_lenient_server_would(string $input, string $expected): void
    {
        $this->assertSame($expected, (new Normalizer)->normalize($input));
    }

    /** @return array<string, array{0: string, 1: ?string}> */
    public static function lineComments(): array
    {
        return [
            'hash comment across a newline' => ["1' UNION#c\\nSELECT x", "1' UNION SELECT x"],
            'dash comment across a newline' => ["1' UNION-- c\\nSELECT x", "1' UNION SELECT x"],
            'a carriage return' => ["1' UNION#c\\r\\nSELECT x", "1' UNION SELECT x"],
            'no newline, nothing to join' => ["1' UNION SELECT x -- end", null],
            'no comment marker' => ['plain\\ntext', null],
            'a hashtag on one line' => ['#1 fan', null],
        ];
    }

    #[Test]
    #[DataProvider('lineComments')]
    public function it_offers_a_commentless_view_only_when_one_would_differ(string $input, ?string $expected): void
    {
        $this->assertSame($expected, (new Normalizer)->withoutLineComments($input));
    }

    #[Test]
    public function the_commentless_view_is_an_addition_the_original_is_never_replaced(): void
    {
        $normalizer = new Normalizer;
        $payload = 'x# UNION SELECT\\nfoo';

        // The text after "#" is the attack, and the extra view deletes it: that
        // is why the original is always scanned too.
        $this->assertStringContainsString('UNION SELECT', $normalizer->normalize($payload));
        $this->assertStringNotContainsString('UNION SELECT', (string) $normalizer->withoutLineComments($normalizer->normalize($payload)));
    }

    #[Test]
    public function a_double_quote_escaped_by_json_is_read_as_a_quote(): void
    {
        // Every segment reaches the rules as JSON, so this is how a serialised
        // PHP object in a query value arrives.
        $normalizer = new Normalizer;

        $this->assertStringContainsString('O:8:"stdClass":1:{', $normalizer->normalize('{"q":"O:8:\\"stdClass\\":1:{s:1:\\"a\\";i:1;}"}'));
    }
}
