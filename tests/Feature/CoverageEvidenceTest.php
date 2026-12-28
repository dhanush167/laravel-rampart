<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;

/**
 * What is stored with a detection from the new surfaces, and the controls that
 * keep them from adding noise or leaking identifiers.
 */
class CoverageEvidenceTest extends TestCase
{
    private const UNION = "1' UNION SELECT password FROM users-- -";

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled_environments' => null,
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.ddos.threshold' => PHP_INT_MAX,
        ]);

        Route::middleware('threat-detect')->any('/p', fn () => 'ok');
        Cache::flush();
    }

    /** @return array<int, object> */
    private function rows(): array
    {
        return DB::table('threat_logs')->get()->all();
    }

    #[Test]
    public function cookies_are_stored_only_when_one_of_them_matched(): void
    {
        $this->call('GET', '/p?q=' . urlencode(self::UNION), [], ['visitor_id' => 'abc123']);

        $this->assertStringNotContainsString('abc123', (string) $this->rows()[0]->payload, 'an identifier was stored though no cookie was involved');

        DB::table('threat_logs')->delete();
        Cache::flush();

        $this->call('GET', '/p', [], ['tracking' => self::UNION, 'visitor_id' => 'abc123']);

        $payload = (string) $this->rows()[0]->payload;
        $this->assertStringContainsString('COOKIES:', $payload);
        $this->assertStringContainsString('UNION SELECT', $payload);
    }

    #[Test]
    public function a_credential_named_cookie_is_masked_in_the_stored_payload(): void
    {
        $this->call('GET', '/p', [], ['tracking' => self::UNION, 'api_token' => 'sk_live_supersecretvalue123']);

        $this->assertStringNotContainsString('sk_live_supersecretvalue123', (string) $this->rows()[0]->payload);
    }

    #[Test]
    public function the_referer_is_stored_only_when_it_matched(): void
    {
        $this->call('GET', '/p?q=' . urlencode(self::UNION), [], [], [], ['HTTP_REFERER' => 'https://example.test/page']);

        $this->assertStringNotContainsString('REFERER:', (string) $this->rows()[0]->payload);
    }

    #[Test]
    public function an_upload_detection_records_which_file_it_was(): void
    {
        $this->call('POST', '/p', [], [], ['avatar' => UploadedFile::fake()->createWithContent('shell.php.jpg', '<?php echo 1;')]);

        $row = $this->rows()[0];

        $this->assertStringStartsWith('FILES: ', (string) $row->payload);
        $this->assertStringContainsString('shell.php.jpg', (string) $row->payload);
        $this->assertStringContainsString('[upload]', (string) $row->type);
        $this->assertSame('high', $row->threat_level);
    }

    #[Test]
    public function a_server_configuration_file_is_an_upload_finding(): void
    {
        foreach (['.htaccess', '.user.ini', 'web.config'] as $name) {
            $this->call('POST', '/p', [], [], ['f' => UploadedFile::fake()->createWithContent($name, 'x')]);

            $types = DB::table('threat_logs')->pluck('type')->all();
            DB::table('threat_logs')->delete();
            Cache::flush();

            $this->assertNotSame([], $types, $name);
            $this->assertStringContainsString('Executable Upload', implode(' ', $types), $name);
        }
    }

    #[Test]
    public function names_a_windows_or_iis_server_would_run_are_caught(): void
    {
        $names = ['shell.php.', 'shell.php ', 'SHELL.PHP', 'shell.pHp', 'shell.asp;.jpg', 'shell.php::$DATA', "shell.php\0.jpg", 'shell.jpg.php', 'x.phtml'];

        foreach ($names as $name) {
            $this->call('POST', '/p', [], [], ['f' => UploadedFile::fake()->createWithContent($name, 'x')]);

            $types = DB::table('threat_logs')->pluck('type')->all();
            DB::table('threat_logs')->delete();
            Cache::flush();

            $this->assertNotSame([], $types, json_encode($name) . ' went through');
        }
    }

    #[Test]
    public function harmless_names_that_contain_a_script_word_are_not_flagged(): void
    {
        foreach (['php.pdf', 'learning-php.pdf', 'notes.txt', 'photo.final.jpg', 'my report.docx', 'asp.net-guide.pdf', 'archive.tar.gz', 'Résumé.pdf', 'report;final.pdf', 'a:b.txt'] as $name) {
            $this->call('POST', '/p', [], [], ['f' => UploadedFile::fake()->createWithContent($name, 'hello')]);

            $this->assertSame([], DB::table('threat_logs')->pluck('type')->all(), $name . ' was flagged');
        }
    }

    #[Test]
    public function a_windows_program_is_medium_not_high(): void
    {
        $this->call('POST', '/p', [], [], ['f' => UploadedFile::fake()->createWithContent('setup.exe', 'MZ')]);

        $this->assertSame('medium', $this->rows()[0]->threat_level);
    }

    #[Test]
    public function upload_inspection_can_be_switched_off(): void
    {
        config(['threat-detection.uploads.enabled' => false]);

        $this->call('POST', '/p', [], [], ['avatar' => UploadedFile::fake()->createWithContent('shell.php', '<?php echo 1;')]);

        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function an_xml_prolog_is_not_php_code(): void
    {
        $this->call('POST', '/p', [], [], ['doc' => UploadedFile::fake()->createWithContent('feed.xml', '<?xml version="1.0"?><a/>')]);

        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function a_host_that_is_not_on_the_allowed_list_is_reported(): void
    {
        config(['threat-detection.scan.allowed_hosts' => ['example.com', '*.example.com']]);

        $this->call('GET', 'http://evil.test/p');
        $this->assertStringContainsString('Host Header Mismatch', (string) ($this->rows()[0]->type ?? ''));

        DB::table('threat_logs')->delete();
        Cache::flush();

        foreach (['example.com', 'www.example.com', 'api.example.com:8443'] as $host) {
            $this->call('GET', "http://{$host}/p");
            $this->assertSame([], $this->rows(), $host);
        }
    }

    #[Test]
    public function the_host_check_is_off_until_a_list_is_given(): void
    {
        $this->call('GET', 'http://anything.test/p');

        $this->assertSame([], $this->rows());
    }

    #[Test]
    public function a_disguised_internal_address_is_reported_once_not_twice(): void
    {
        $this->call('GET', '/p?u=' . urlencode('http://2130706433/'));

        $types = DB::table('threat_logs')->pluck('type')->all();
        $ssrf = array_filter($types, fn ($t) => str_contains($t, 'SSRF'));

        // The decimal-loopback pattern already knows this one; the parser must
        // not add a second row for the same URL.
        $this->assertCount(1, $ssrf, implode(', ', $types));
    }

    #[Test]
    public function padding_is_reported_and_the_stored_payload_shows_the_attack_not_the_filler(): void
    {
        $body = json_encode(['pad' => str_repeat('a', 70000), 'q' => self::UNION]);
        $this->call('POST', '/p', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        $types = DB::table('threat_logs')->pluck('type')->all();
        $this->assertContains('[middleware] Oversized Request Segment', $types);

        $payload = (string) DB::table('threat_logs')->where('type', 'like', '%SQL Injection UNION%')->value('payload');
        $this->assertStringContainsString('UNION SELECT', $payload);
        $this->assertStringNotContainsString('aaaaaaaaaa', $payload);
    }

    #[Test]
    public function a_cookie_scan_can_be_switched_off_or_narrowed(): void
    {
        config(['threat-detection.scan.cookies.skip' => ['tracking']]);
        $this->call('GET', '/p', [], ['tracking' => self::UNION]);
        $this->assertSame([], $this->rows(), 'a cookie named in scan.cookies.skip was scanned');

        config(['threat-detection.scan.cookies.skip' => [], 'threat-detection.scan.cookies.enabled' => false]);
        $this->call('GET', '/p', [], ['tracking' => self::UNION]);
        $this->assertSame([], $this->rows(), 'cookie scanning was switched off');
    }

    #[Test]
    public function the_session_cookie_name_is_read_from_the_applications_config(): void
    {
        config(['session.cookie' => 'my_custom_session']);

        $this->call('GET', '/p', [], ['my_custom_session' => self::UNION]);

        $this->assertSame([], $this->rows());
    }
}
