<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Dhanush167\ThreatDetection\Detection\ScanWindows;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Can an attacker hide a payload by putting filler in front of it?
 *
 * Every segment used to be cut at its first 8,000 bytes before scanning, so a
 * request with 8 KB of filler ahead of a UNION SELECT recorded nothing. The
 * segments are now scanned in overlapping windows, and whatever lies beyond
 * the scan budget is reported rather than passed in silence.
 */
class ScanWindowTest extends TestCase
{
    private const SQLI = "' UNION SELECT username,password FROM users--";

    private const SQLI_TYPE = '[middleware] SQL Injection UNION';

    private const OVERSIZED_TYPE = '[middleware] Oversized Request Segment';

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'threat-detection.detection_mode' => 'balanced',
            'threat-detection.min_confidence' => 0,
            'threat-detection.max_detections_per_request' => 0,
            'threat-detection.api_route_filtering.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'cache.default' => 'array',
        ]);

        Route::middleware('threat-detect')->any('/s', fn () => response('OK', 200));
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    /** @return array<int, string> */
    private function types(): array
    {
        return DB::table('threat_logs')->pluck('type')->all();
    }

    private function filler(int $bytes): string
    {
        return str_repeat('A', $bytes);
    }

    // ── filler in front of the payload ─────────────────────────────────────

    /** @return array<string, array{int}> */
    public static function fillerSizes(): array
    {
        return [
            'just past the old cap' => [8_100],
            'well past it' => [9_000],
            'tens of kilobytes' => [30_000],
            'near the end of the budget' => [55_000],
        ];
    }

    #[Test]
    #[DataProvider('fillerSizes')]
    public function a_form_field_cannot_be_pushed_out_of_view_by_filler(int $bytes): void
    {
        $this->post('/s', ['a' => $this->filler($bytes), 'q' => self::SQLI]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    #[DataProvider('fillerSizes')]
    public function a_json_body_cannot_be_pushed_out_of_view_by_filler(int $bytes): void
    {
        $this->postJson('/s', ['a' => $this->filler($bytes), 'q' => self::SQLI]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    #[DataProvider('fillerSizes')]
    public function a_query_string_cannot_be_pushed_out_of_view_by_filler(int $bytes): void
    {
        $this->get('/s?' . http_build_query(['a' => $this->filler($bytes), 'q' => self::SQLI]));

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    public function a_header_cannot_be_pushed_out_of_view_by_filler(): void
    {
        $this->withHeaders([
            'X-Aaa-Pad' => $this->filler(9_000),
            'X-Zzz-Probe' => self::SQLI,
        ])->get('/s');

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    public function the_payload_is_still_found_when_it_comes_first(): void
    {
        $this->post('/s', ['q' => self::SQLI, 'a' => $this->filler(9_000)]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    // ── the boundary between windows ───────────────────────────────────────

    /** @return array<string, array{int}> */
    public static function boundaryOffsets(): array
    {
        $cases = [];

        foreach ([7_900, 7_950, 7_975, 7_985, 7_990, 7_995, 8_000, 8_005, 8_020, 8_100, 15_000, 15_480, 15_500] as $pad) {
            $cases["{$pad} bytes of filler first"] = [$pad];
        }

        return $cases;
    }

    #[Test]
    #[DataProvider('boundaryOffsets')]
    public function a_payload_straddling_a_window_boundary_is_still_found(int $pad): void
    {
        $this->post('/s', ['a' => $this->filler($pad), 'q' => self::SQLI]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    public function a_payload_buried_in_the_middle_of_a_large_body_is_found(): void
    {
        $this->post('/s', [
            'a' => $this->filler(25_000),
            'q' => self::SQLI,
            'z' => $this->filler(25_000),
        ]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    public function an_evasion_marker_in_the_raw_body_is_found_after_filler(): void
    {
        $body = 'a=' . $this->filler(9_000) . '&q=admin%00.php';

        $this->call('POST', '/s', [], [], [], [
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            'CONTENT_LENGTH' => strlen($body),
        ], $body);

        $this->assertContains('[middleware] Null Byte Injection', $this->types());
    }

    // ── nothing is counted twice, and clean traffic stays clean ────────────

    #[Test]
    public function a_payload_seen_in_two_overlapping_windows_scores_the_same_as_one_seen_once(): void
    {
        $this->post('/s', ['q' => self::SQLI]);
        $plain = DB::table('threat_logs')->where('type', self::SQLI_TYPE)->value('confidence_score');

        DB::table('threat_logs')->delete();
        Cache::flush();

        // 7,800 bytes of filler puts the payload in the 512-byte overlap, so
        // both the first and the second window contain all of it.
        $this->post('/s', ['a' => $this->filler(7_800), 'q' => self::SQLI]);

        $rows = DB::table('threat_logs')->where('type', self::SQLI_TYPE)->get();

        $this->assertCount(1, $rows);
        $this->assertSame($plain, $rows[0]->confidence_score);
    }

    #[Test]
    public function a_large_clean_body_that_fits_the_budget_records_nothing(): void
    {
        $this->post('/s', ['bio' => str_repeat('hello world ', 3_000)]);

        $this->assertSame([], $this->types());
    }

    // ── what lies beyond the budget ────────────────────────────────────────

    #[Test]
    public function filler_beyond_the_budget_is_reported_and_no_longer_hides_the_payload(): void
    {
        $this->post('/s', ['a' => $this->filler(70_000), 'q' => self::SQLI]);

        $types = $this->types();

        // Both. The payload used to sit past the scan budget and go unread, with
        // the oversized report as the only trace; a segment over budget is now
        // reduced to the fields that could carry an attack, so filler in one
        // field cannot push another out of view. The size is still reported:
        // that much data in one request is a signal of its own.
        $this->assertContains(self::OVERSIZED_TYPE, $types);
        $this->assertContains(self::SQLI_TYPE, $types, 'Padding in one field must not hide an injection in another.');
    }

    #[Test]
    public function raising_the_budget_brings_the_payload_back_into_view(): void
    {
        config(['threat-detection.scan.max_windows' => 40]);

        $this->post('/s', ['a' => $this->filler(70_000), 'q' => self::SQLI]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
        $this->assertNotContains(self::OVERSIZED_TYPE, $this->types());
    }

    #[Test]
    public function the_oversized_report_can_be_switched_off(): void
    {
        config(['threat-detection.scan.flag_oversized' => false]);

        $this->post('/s', ['bio' => $this->filler(70_000)]);

        $this->assertSame([], $this->types());
    }

    #[Test]
    public function the_oversized_report_has_the_configured_level(): void
    {
        config(['threat-detection.scan.oversized_level' => 'medium']);

        $this->post('/s', ['bio' => $this->filler(70_000)]);

        $this->assertSame(
            'medium',
            DB::table('threat_logs')->where('type', self::OVERSIZED_TYPE)->value('threat_level')
        );
    }

    #[Test]
    public function an_unknown_oversized_level_falls_back_to_the_default(): void
    {
        config(['threat-detection.scan.oversized_level' => 'catastrophic']);

        $this->post('/s', ['bio' => $this->filler(70_000)]);

        $this->assertSame(
            'medium',
            DB::table('threat_logs')->where('type', self::OVERSIZED_TYPE)->value('threat_level')
        );
    }

    #[Test]
    public function relaxed_mode_does_not_report_oversized_segments(): void
    {
        config(['threat-detection.detection_mode' => 'relaxed']);

        $this->post('/s', ['bio' => $this->filler(70_000)]);

        $this->assertNotContains(self::OVERSIZED_TYPE, $this->types());
    }

    #[Test]
    public function a_nonsense_window_setting_cannot_disable_scanning(): void
    {
        config([
            'threat-detection.scan.window_bytes' => -5,
            'threat-detection.scan.window_overlap' => 'lots',
            'threat-detection.scan.max_windows' => 0,
        ]);

        $this->post('/s', ['q' => self::SQLI]);

        $this->assertContains(self::SQLI_TYPE, $this->types());
    }

    #[Test]
    public function the_scan_budget_is_what_the_documentation_says_it_is(): void
    {
        [$windows, $truncated] = ScanWindows::split(str_repeat('x', 8_000));
        $this->assertCount(1, $windows);
        $this->assertFalse($truncated);

        [$windows, $truncated] = ScanWindows::split(str_repeat('x', 8_001));
        $this->assertCount(2, $windows);
        $this->assertFalse($truncated);

        // Eight windows of 8,000 bytes, each starting 7,488 further on, end at
        // byte 60,416.
        [$windows, $truncated] = ScanWindows::split(str_repeat('x', 60_416));
        $this->assertCount(8, $windows);
        $this->assertFalse($truncated);

        [$windows, $truncated] = ScanWindows::split(str_repeat('x', 60_417));
        $this->assertCount(8, $windows);
        $this->assertTrue($truncated);
    }
}
