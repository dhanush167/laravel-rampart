<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Services\PatternValidators;
use Dhanush167\ThreatDetection\Services\RegionalPacks;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;

/**
 * Country-specific personal-data patterns are a pack the operator opts into.
 *
 * A ten-digit run is a mobile number in one country and an order id in the next,
 * so shipping one country's identifiers as everyone's default put a false
 * alarm in front of every other country's users. They are off until switched on.
 */
class RegionalPacksTest extends TestCase
{
    private const PROFILE = ['name' => 'Priya Sharma', 'mobile' => '9876543210', 'pan' => 'ABCDE1234F'];

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'threat-detection.detection_mode' => 'balanced',
            'threat-detection.min_confidence' => 0,
            'threat-detection.api_route_filtering.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'cache.default' => 'array',
        ]);

        Route::middleware('threat-detect')->post('/profile', fn () => response('OK'));
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    /** @return array<string, string> label => level */
    private function logged(): array
    {
        return DB::table('threat_logs')->pluck('threat_level', 'type')->mapWithKeys(
            fn ($level, $type) => [preg_replace('/^\[[^\]]+\]\s*/', '', $type) => $level]
        )->all();
    }

    private function enableIndia(): void
    {
        config(['threat-detection.regional_packs.india' => true]);
        ThreatDetectionService::flushCaches();
    }

    // ── off by default ─────────────────────────────────────────────────────

    #[Test]
    public function a_profile_form_with_a_real_indian_mobile_and_pan_is_not_an_attack_by_default(): void
    {
        $this->postJson('/profile', self::PROFILE)->assertOk();

        $this->assertSame([], $this->logged());
    }

    #[Test]
    public function the_pack_is_off_in_the_shipped_config(): void
    {
        $config = file_get_contents(__DIR__ . '/../../config/threat-detection.php');

        $this->assertStringContainsString("'india' => env('THREAT_DETECTION_PII_INDIA', false)", $config);
        $this->assertStringNotContainsString("'/\\b[A-Z]{5}[0-9]{4}[A-Z]\\b/' => 'PAN Number Detected'", $config);
    }

    #[Test]
    public function an_unset_pack_has_no_patterns_and_redacts_nothing(): void
    {
        $this->assertSame([], RegionalPacks::enabled());
        $this->assertSame([], RegionalPacks::patterns());
        $this->assertSame([], RegionalPacks::labels());
    }

    // ── switched on ────────────────────────────────────────────────────────

    #[Test]
    public function the_india_pack_detects_the_identifiers_at_the_levels_it_always_did(): void
    {
        $this->enableIndia();

        $this->postJson('/profile', self::PROFILE)->assertOk();

        $this->assertEquals([
            'Mobile Number Detected' => 'low',
            'PAN Number Detected' => 'high',
            'Bank Account Number Detected' => 'high',
        ], $this->logged());
    }

    #[Test]
    public function the_pack_names_exactly_the_five_labels_it_detects_and_redacts(): void
    {
        $this->enableIndia();

        $labels = RegionalPacks::labels();
        sort($labels);

        $this->assertSame([
            'Aadhaar Number Detected',
            'Bank Account Number Detected',
            'IFSC Code Detected',
            'Mobile Number Detected',
            'PAN Number Detected',
        ], $labels);
    }

    #[Test]
    public function a_switch_that_is_not_a_boolean_is_read_the_way_env_would_give_it(): void
    {
        foreach ([true, 'true', '1', 1, 'on'] as $on) {
            config(['threat-detection.regional_packs' => ['india' => $on]]);
            $this->assertSame(['india'], RegionalPacks::enabled(), var_export($on, true));
        }

        foreach ([false, 'false', '0', 0, '', null, 'off'] as $off) {
            config(['threat-detection.regional_packs' => ['india' => $off]]);
            $this->assertSame([], RegionalPacks::enabled(), var_export($off, true));
        }
    }

    #[Test]
    public function a_pack_that_does_not_exist_is_ignored(): void
    {
        config(['threat-detection.regional_packs' => ['atlantis' => true]]);

        $this->assertSame([], RegionalPacks::enabled());
    }

    // ── the Aadhaar checksum ───────────────────────────────────────────────

    /** A 12-digit run that passes (or fails) the Verhoeff checksum. */
    private function aadhaar(bool $valid): string
    {
        for ($check = 0; $check < 10; $check++) {
            $candidate = '23412341234' . $check;

            if (PatternValidators::passes('verhoeff', $candidate) === $valid) {
                return $candidate;
            }
        }

        $this->fail('no candidate found');
    }

    #[Test]
    public function a_twelve_digit_run_is_an_aadhaar_number_only_if_its_checksum_holds(): void
    {
        $this->enableIndia();

        // Under a field name that says what it is: these digit-run patterns are
        // gated on such a word, so that order ids and timestamps do not trip them.
        $this->postJson('/profile', ['aadhaar' => $this->aadhaar(valid: false)]);
        $this->assertArrayNotHasKey('Aadhaar Number Detected', $this->logged(), 'an order id was taken for an Aadhaar number');

        DB::table('threat_logs')->delete();
        Cache::flush();

        $this->postJson('/profile', ['aadhaar' => $this->aadhaar(valid: true)]);
        $this->assertSame('high', $this->logged()['Aadhaar Number Detected'] ?? null);
    }

    // ── redaction and precedence ───────────────────────────────────────────

    #[Test]
    public function what_the_pack_detects_is_not_stored_in_the_clear(): void
    {
        $this->enableIndia();

        $this->postJson('/profile', self::PROFILE);

        $stored = implode(' ', DB::table('threat_logs')->pluck('payload')->all());

        $this->assertNotSame('', $stored);
        $this->assertStringNotContainsString('9876543210', $stored);
        $this->assertStringNotContainsString('ABCDE1234F', $stored);
    }

    #[Test]
    public function an_operators_own_pattern_for_the_same_regex_replaces_the_packs(): void
    {
        config(['threat-detection.custom_patterns' => [
            '/\b[A-Z]{5}[0-9]{4}[A-Z]\b/' => ['label' => 'Tax Id Detected', 'level' => 'medium'],
        ]]);
        $this->enableIndia();

        $this->postJson('/profile', ['pan' => 'ABCDE1234F']);

        $logged = $this->logged();

        $this->assertSame('medium', $logged['Tax Id Detected'] ?? null);
        $this->assertArrayNotHasKey('PAN Number Detected', $logged);
    }
}
