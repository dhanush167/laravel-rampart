<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Ordinary text that the signatures added for tautologies, comment terminators,
 * error-based injection and command substitution must leave alone.
 *
 * Written from a probe of 40 realistic strings; one of them is a known false
 * positive, documented below rather than hidden. Other labels (the older
 * Command Chain Injection fires on "a || b", for example) are out of scope here:
 * this file is about what the new ones do.
 */
class NewPatternsFalsePositiveTest extends TestCase
{
    private const NEW_LABELS = ['SQLi Tautology', 'SQLi Comment Terminator', 'SQLi Error-based', 'RCE Command Substitution', 'SSRF Obfuscated Address', 'Overlong UTF-8 Encoding'];

    /** @return array<string, array{0: string}> */
    public static function ordinaryText(): array
    {
        $strings = [
            "O'Brien or O'Neil", "rock 'n' roll", "Don't -- ever do that", "it's a 'yes' or 'no' question", "# Heading\n\n## Subheading\n- item",
            'Call me at 555-1234 or email me', 'my--site.com/page', 'price: 10-20 USD or 30--40', "Tom's Diner & Bar's menu", "she said 'hello' and he said 'bye'",
            "The ratio is 3:2 or 5:4 and that's fine", 'x = 5 and y = 10 or z = 15', '1 or 2 apples', "either 'a' or 'b'", 'first-name or last-name',
            "git commit -m 'fix typo'", 'use `npm install` then `npm run build`', 'echo "hello" # prints hello', 'SELECT is a keyword in SQL', "I'd like tea or coffee, and a scone",
            'if (a && b) return true', "He's 6'2\" tall -- or so he says", "O'Reilly's 'Learning PHP' or 'Learning SQL'", 'see item #5 and item #6',
            "email: o'brien+tag@example.com", '100% cotton or 50% wool', 'https://example.com/a--b/c?x=1&y=2', 'C:\\Users\\Ann\\new folder\\test.txt', '{"a":"b","c":[1,2,3]}',
            "Dear Sir or Madam,\nI'd like to apply...", 'Terms and conditions apply -- see store', "Rock'n'Roll or Jazz", "it's 'true' or 'false'", "won't you or won't you not",
            'price > 5 and price < 10', "name = 'Ann' is fine", "the 'and' operator, the 'or' operator", "x' marks the spot", 'use the `ls` command or the `id` column',
            'the id is 5', 'run the whoami command', 'a $(5) fee', 'chr(65) is A', 'value($x) returns it',
        ];

        return array_combine(array_map(fn ($s) => substr((string) json_encode($s), 0, 50), $strings), array_map(fn ($s) => [$s], $strings));
    }

    /** @return array<int, string> */
    private function newLabelsIn(string $value): array
    {
        $segments = ['path' => '/x', 'query' => json_encode(['q' => $value], JSON_UNESCAPED_SLASHES), 'body' => '', 'headers' => '', 'cookies' => '', 'referer' => '', 'params' => '', 'raw' => ''];

        $labels = array_column(app('threat-detection')->detectThreatPatternsWithContext($segments, 't'), 'label');

        return array_values(array_intersect($labels, self::NEW_LABELS));
    }

    #[Test]
    #[DataProvider('ordinaryText')]
    public function the_new_signatures_leave_ordinary_text_alone(string $value): void
    {
        $this->assertSame([], $this->newLabelsIn($value), $value);
    }

    /**
     * The one known false positive: the attacker's `' -- -` written with three
     * hyphens after a closing quote. Prose does this very rarely, and the
     * attack form is common, so it is kept. If this stops failing, say so in the
     * changelog.
     */
    #[Test]
    public function the_known_false_positive_is_documented(): void
    {
        $this->assertSame(['SQLi Comment Terminator'], $this->newLabelsIn("'quoted' --- dash"));
    }
}
