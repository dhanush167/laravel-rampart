<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Each case is an attack that went through the shipped middleware, on default
 * configuration, without a row being written. They are the gaps the
 * architecture review found by sending real requests (WAF-ARCHITECTURE-REVIEW.md
 * §2.2, G1-G14), kept as regression tests: a detection that is lost again fails
 * here, by name.
 *
 * Every case has an unmistakable counterpart in the negative controls below,
 * because a detection that fires on ordinary traffic is not coverage.
 */
class CoverageGapsTest extends TestCase
{
    private const UNION = "1' UNION SELECT password FROM users-- -";

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        // Defaults throughout: the gaps were found on a stock install, so the
        // fixes are tested on one. Only what keeps the test deterministic is set.
        config([
            'cache.default' => 'array',
            'threat-detection.enabled_environments' => null,
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.ddos.threshold' => PHP_INT_MAX,
        ]);

        Route::middleware('threat-detect')->group(function () {
            Route::any('/p', fn () => 'ok');
            Route::any('/api/p', fn () => 'ok');
        });

        Cache::flush();
    }

    /** @return array<int, string> */
    private function types(): array
    {
        $types = DB::table('threat_logs')->pluck('type')->all();
        DB::table('threat_logs')->delete();
        Cache::flush();

        return $types;
    }

    /** @param  array<int, string>  $expectedAnyOf */
    private function assertDetected(array $expectedAnyOf, string $why): void
    {
        $types = $this->types();

        foreach ($types as $type) {
            foreach ($expectedAnyOf as $expected) {
                if (str_contains($type, $expected)) {
                    $this->addToAssertionCount(1);

                    return;
                }
            }
        }

        $this->fail("{$why}: expected one of [" . implode(', ', $expectedAnyOf) . '], got [' . implode(', ', $types) . ']');
    }

    private function assertQuiet(string $why): void
    {
        $this->assertSame([], $this->types(), $why);
    }

    // ── G1, G2: the request carries more than a query and a body ──────────

    #[Test]
    public function g1_an_attack_in_a_cookie_is_detected(): void
    {
        $this->call('GET', '/p', [], ['tracking' => self::UNION]);

        $this->assertDetected(['SQL Injection UNION'], 'SQL injection in a cookie value');
    }

    #[Test]
    public function g2_an_attack_in_the_referer_is_detected(): void
    {
        $this->call('GET', '/p', [], [], [], ['HTTP_REFERER' => 'https://example.test/?q=' . urlencode(self::UNION)]);

        $this->assertDetected(['SQL Injection UNION'], 'SQL injection in the Referer header');
    }

    #[Test]
    public function g2_an_attack_in_a_later_value_of_a_repeated_header_is_detected(): void
    {
        $request = Request::create('/p', 'GET');
        $request->headers->set('X-Custom', ['fine', 'also fine', '<script>alert(1)</script>'], true);

        app('threat-detection')->detectAndLogFromRequest($request);

        $this->assertDetected(['XSS'], 'XSS in the third value of a header');
    }

    // ── G3, G4, G9: bodies that are neither a form nor JSON ───────────────

    #[Test]
    public function g3_xxe_in_an_xml_body_is_detected(): void
    {
        $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>';
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/xml'], $xml);

        $this->assertDetected(['XXE'], 'XXE in an XML request body');
    }

    #[Test]
    public function g4_sql_injection_in_a_plain_text_body_is_detected(): void
    {
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'text/plain'], self::UNION);

        $this->assertDetected(['SQL Injection UNION'], 'SQL injection in a text/plain body');
    }

    #[Test]
    public function g4_sql_injection_in_malformed_json_is_detected(): void
    {
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"q": "' . self::UNION . '"');

        $this->assertDetected(['SQL Injection UNION'], 'SQL injection in JSON that does not parse');
    }

    #[Test]
    public function g9_xxe_at_the_start_of_a_large_xml_body_is_detected(): void
    {
        $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;' . str_repeat('A', 70000) . '</r>';
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/xml', 'CONTENT_LENGTH' => (string) strlen($xml)], $xml);

        $this->assertDetected(['XXE'], 'XXE in the first bytes of a 70 KB body');
    }

    #[Test]
    public function g9_a_large_unreadable_body_is_reported_not_passed_in_silence(): void
    {
        $body = str_repeat('A', 70000);
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'text/plain', 'CONTENT_LENGTH' => (string) strlen($body)], $body);

        $this->assertDetected(['Oversized Request Segment'], 'a body larger than the scan budget');
    }

    // ── G5: uploads ───────────────────────────────────────────────────────

    #[Test]
    public function g5_a_php_file_uploaded_as_an_image_is_detected(): void
    {
        $file = UploadedFile::fake()->createWithContent('avatar.php.jpg', '<?php system($_GET["c"]); ?>');
        $this->call('POST', '/p', [], [], ['avatar' => $file]);

        $this->assertDetected(['Upload'], 'a PHP web shell with a double extension');
    }

    #[Test]
    public function g5_php_code_inside_an_innocently_named_file_is_detected(): void
    {
        $file = UploadedFile::fake()->createWithContent('photo.jpg', "GIF89a\n<?php system(\$_GET['c']); ?>");
        $this->call('POST', '/p', [], [], ['avatar' => $file]);

        $this->assertDetected(['PHP Code in Upload'], 'PHP code in a file named .jpg');
    }

    #[Test]
    public function g5_an_executable_extension_is_detected_even_with_harmless_content(): void
    {
        $file = UploadedFile::fake()->createWithContent('notes.phtml', 'hello');
        $this->call('POST', '/p', [], [], ['doc' => $file]);

        $this->assertDetected(['Executable Upload'], 'an executable extension');
    }

    #[Test]
    public function g5_an_svg_with_a_script_is_detected(): void
    {
        $file = UploadedFile::fake()->createWithContent('logo.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
        $this->call('POST', '/p', [], [], ['logo' => $file]);

        $this->assertDetected(['SVG'], 'script inside an uploaded SVG');
    }

    // ── G6, G7, G11, G14: encodings and SQL forms ─────────────────────────

    /** @return array<string, array{0: string, 1: array<int, string>}> */
    public static function queryAttacks(): array
    {
        return [
            'g6 mysql versioned comment' => ["1' /*!50000UNION*/ /*!50000SELECT*/ password FROM users-- -", ['SQL Injection UNION']],
            'g6 mysql hash comment across a line' => ["1' UNION#c\nSELECT password FROM users", ['SQL Injection UNION']],
            'g6 dash comment across a line' => ["1' UNION-- c\nSELECT password FROM users", ['SQL Injection UNION']],
            'g7 classic tautology' => ["' OR '1'='1", ['SQLi Tautology']],
            'g7 boolean literal and comment' => ["admin' or true-- -", ['SQLi Tautology', 'SQLi Comment Terminator']],
            'g7 numeric tautology without quotes' => ['1 or 2=2', ['SQLi Tautology', 'SQL Boolean Check']],
            'g7 login bypass comment' => ["admin'--", ['SQLi Comment Terminator']],
            'g7 error based extractvalue' => ['1 AND extractvalue(1,concat(0x7e,version()))', ['SQLi Error-based']],
            'g7 error based updatexml' => ["1' and updatexml(1,concat(0x7e,user()),1)-- -", ['SQLi Error-based']],
            'g11 command substitution' => ['$(id)', ['Command Substitution']],
            'g11 backtick command' => ['`whoami`', ['Command Substitution']],
            'g14 fullwidth script tag' => ['＜script＞alert(1)＜/script＞', ['XSS']],
            'g14 double encoded overlong traversal' => ['..%c0%af..%c0%afetc%c0%afpasswd', ['Directory Traversal', 'Overlong UTF-8']],
        ];
    }

    /** @param  array<int, string>  $expected */
    #[Test]
    #[DataProvider('queryAttacks')]
    public function an_encoded_or_unusual_query_attack_is_detected(string $payload, array $expected): void
    {
        $this->call('GET', '/p?q=' . rawurlencode($payload));

        $this->assertDetected($expected, $payload);
    }

    #[Test]
    public function g14_a_raw_overlong_utf8_traversal_is_detected(): void
    {
        $this->call('GET', '/p?file=..%c0%af..%c0%afetc%c0%afpasswd');

        $this->assertDetected(['Overlong UTF-8', 'Directory Traversal'], 'overlong UTF-8 in the raw query string');
    }

    // ── G8: padding ───────────────────────────────────────────────────────

    #[Test]
    public function g8_an_attack_behind_seventy_kilobytes_of_json_padding_is_detected(): void
    {
        $body = json_encode(['pad' => str_repeat('a', 70000), 'q' => self::UNION]);
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        $this->assertDetected(['SQL Injection UNION'], 'an injection after 70 KB of padding in another field');
    }

    #[Test]
    public function g8_an_attack_behind_many_padding_fields_is_detected(): void
    {
        $fields = [];

        for ($i = 0; $i < 4000; $i++) {
            $fields["f{$i}"] = 'lorem ipsum dolor sit amet';
        }

        $fields['zz'] = self::UNION;
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], json_encode($fields));

        $this->assertDetected(['SQL Injection UNION'], 'an injection after 4,000 clean fields');
    }

    #[Test]
    public function g8_an_attack_behind_padding_in_a_form_post_is_detected(): void
    {
        $this->call('POST', '/p', ['pad' => str_repeat('a', 70000), 'q' => self::UNION]);

        $this->assertDetected(['SQL Injection UNION'], 'an injection after 70 KB of padding in a form field');
    }

    /**
     * The pre-screen keeps any field with a suspicious character in it, so
     * filler that carries one is kept too, and a single 70 KB field of it spends
     * the whole budget. Each of these defeated the first version of the fix.
     */
    #[Test]
    public function g8_padding_that_itself_looks_suspicious_does_not_hide_the_payload(): void
    {
        $body = json_encode(['pad' => str_repeat('a;', 35000), 'q' => self::UNION]);
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        $this->assertDetected(['SQL Injection UNION'], 'an injection after a 70 KB field that contains semicolons');
    }

    #[Test]
    public function g8_thousands_of_small_suspicious_fields_do_not_hide_the_payload(): void
    {
        $fields = [];

        for ($i = 0; $i < 4000; $i++) {
            $fields["f{$i}"] = 'a;b';
        }

        $fields['zz'] = self::UNION;
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], json_encode($fields));

        $this->assertDetected(['SQL Injection UNION'], 'an injection after 4,000 small suspicious fields');
    }

    #[Test]
    public function g8_a_payload_in_the_middle_of_a_large_single_field_is_detected(): void
    {
        $body = json_encode(['bio' => str_repeat('a', 25000) . self::UNION . str_repeat('b', 25000)]);
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        $this->assertDetected(['SQL Injection UNION'], 'an injection in the middle of one 50 KB field');
    }

    #[Test]
    public function g8_a_small_payload_field_survives_several_huge_suspicious_fields(): void
    {
        $body = json_encode([
            'a' => str_repeat("x'", 40000),
            'b' => str_repeat("y'", 40000),
            'c' => str_repeat("z'", 40000),
            'q' => self::UNION,
        ]);
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        $this->assertDetected(['SQL Injection UNION'], 'an injection beside three 80 KB suspicious fields');
    }

    // ── G10: /api/ must not hide the serious medium-severity attacks ──────

    #[Test]
    public function g10_ssrf_against_the_metadata_service_on_an_api_route_is_detected(): void
    {
        $this->call('GET', '/api/p?u=' . rawurlencode('http://169.254.169.254/latest/meta-data/'));

        $this->assertDetected(['SSRF'], 'SSRF on /api/');
    }

    #[Test]
    public function g10_path_traversal_on_an_api_route_is_detected(): void
    {
        $this->call('GET', '/api/p?f=' . rawurlencode('../../../../etc/passwd'));

        $this->assertDetected(['Directory Traversal', 'Sensitive File Access'], 'traversal on /api/');
    }

    #[Test]
    public function g10_low_severity_noise_on_an_api_route_is_still_suppressed(): void
    {
        $this->call('GET', '/api/p', [], [], [], ['HTTP_USER_AGENT' => 'python-requests/2.31']);

        $this->assertQuiet('a scripted client on an API route');
    }

    // ── G12, G13: obfuscated addresses, and names that PHP rewrites ───────

    /** @return array<string, array{0: string}> */
    public static function obfuscatedHosts(): array
    {
        return [
            'decimal metadata address' => ['http://2852039166/latest/meta-data/'],
            'hex loopback' => ['http://0x7f000001/admin'],
            'octal loopback' => ['http://0177.0.0.1/admin'],
            'short loopback' => ['http://127.1/admin'],
            'ipv6 loopback' => ['http://[::1]/admin'],
            'ipv4 mapped ipv6' => ['http://[::ffff:7f00:1]/admin'],
            'userinfo trick' => ['http://expected.example@2130706433/'],
        ];
    }

    #[Test]
    #[DataProvider('obfuscatedHosts')]
    public function g12_a_url_that_points_at_an_internal_address_in_disguise_is_detected(string $url): void
    {
        $this->call('GET', '/p?target=' . rawurlencode($url));

        $this->assertDetected(['SSRF'], $url);
    }

    #[Test]
    public function g13_sql_injection_in_a_parameter_name_is_detected(): void
    {
        $this->call('GET', '/p?' . rawurlencode(self::UNION) . '=x');

        $this->assertDetected(['SQL Injection UNION'], 'SQL injection in a parameter name');
    }

    // ── negative controls: ordinary traffic stays quiet ───────────────────

    /** @return array<string, array{0: string}> */
    public static function ordinaryQueries(): array
    {
        return [
            'a search' => ['how to select the best laptop'],
            'an apostrophe and a semicolon' => ["O'Reilly; best books"],
            'prose with a dash and quotes' => ["the 'best' option -- by far"],
            'a hashtag' => ['#1 fan, see #winning'],
            'markdown code span' => ['use the `ls` command'],
            'a dollar amount' => ['costs $(5) or less'],
            'or in a sentence' => ['tea or coffee, you decide'],
            'an equation' => ['2+2=4, so the sum is right'],
            'a price comparison' => ['items under 50 or over 100'],
            'an ordinary url' => ['https://example.com/products?id=5&ref=home'],
            'a public ip' => ['http://203.0.113.9/health'],
            'a hostname that merely contains a number' => ['http://shop2.example.com/'],
        ];
    }

    #[Test]
    #[DataProvider('ordinaryQueries')]
    public function ordinary_input_is_not_flagged(string $value): void
    {
        $this->call('GET', '/p?q=' . rawurlencode($value));

        $this->assertQuiet($value);
    }

    #[Test]
    public function ordinary_cookies_and_a_search_engine_referer_are_not_flagged(): void
    {
        $this->call('GET', '/p', [], ['theme' => 'dark', 'consent' => 'yes', 'lang' => 'en-GB', '_ga' => 'GA1.2.1234567890.1700000000'], [], [
            // "select … from" is ordinary English, and a Referer carries whatever
            // the visitor typed into somebody else's search box.
            'HTTP_REFERER' => 'https://www.google.com/search?q=how+to+select+the+best+laptop+from+a+shop&oq=100%25+cotton',
        ]);

        $this->assertQuiet('plain cookies and a search referer');
    }

    #[Test]
    public function the_session_the_xsrf_token_and_encrypted_cookies_are_not_scanned(): void
    {
        // Laravel's encrypted payload is base64 of {"iv":...}, which begins eyJ
        // and so looks exactly like a JWT. The session cookie is the same.
        $encrypted = base64_encode(json_encode(['iv' => base64_encode(random_bytes(16)), 'value' => base64_encode(random_bytes(64)), 'mac' => bin2hex(random_bytes(32)), 'tag' => '']));

        $this->call('GET', '/p', [], [
            config('session.cookie') => $encrypted,
            'XSRF-TOKEN' => $encrypted,
            'remember_web_59ba36addc2b2f9401580f014c7f58ea4e30989d' => $encrypted,
            'some_app_cookie' => $encrypted,
        ]);

        $this->assertQuiet('framework and encrypted cookies');
    }

    #[Test]
    public function ordinary_xml_text_and_malformed_json_bodies_are_not_flagged(): void
    {
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/xml'], '<?xml version="1.0" encoding="UTF-8"?><order><id>5</id><note>Leave at the door</note></order>');
        $this->assertQuiet('an ordinary XML body');

        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'text/plain'], "Dear team,\nplease choose the best option from the list below.\nThanks");
        $this->assertQuiet('an ordinary text body');

        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"name": "Ann"');
        $this->assertQuiet('ordinary malformed JSON');
    }

    #[Test]
    public function ordinary_uploads_are_not_flagged(): void
    {
        $png = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');

        $this->call('POST', '/p', [], [], [
            'photo' => UploadedFile::fake()->createWithContent('holiday.png', $png),
            'cv' => UploadedFile::fake()->createWithContent('cv.pdf', "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"),
            'data' => UploadedFile::fake()->createWithContent('report.csv', "name,qty\nwidget,5\n"),
            'logo' => UploadedFile::fake()->createWithContent('logo.svg', '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10" fill="#c00"/></svg>'),
            'archive' => UploadedFile::fake()->createWithContent('backup.tar.gz', random_bytes(256)),
        ]);

        $this->assertQuiet('ordinary uploads');
    }
}
