<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/**
 * The defaults a fresh install runs with.
 *
 * Read from the literal text of the config file rather than by evaluating it:
 * env() answers from the test environment, which sets values of its own, so an
 * evaluated default would say nothing about what ships.
 *
 * A default here is a decision about the people who never open the config file.
 * Changing one should be deliberate, which is what failing this test is for.
 */
class ShippedDefaultsTest extends TestCase
{
    private function config(): string
    {
        return file_get_contents(__DIR__ . '/../../config/threat-detection.php');
    }

    #[Test]
    public function retention_is_on_and_keeps_ninety_days(): void
    {
        $this->assertStringContainsString("'enabled' => env('THREAT_DETECTION_RETENTION', true)", $this->config());
        $this->assertStringContainsString("'days' => env('THREAT_DETECTION_RETENTION_DAYS', 90)", $this->config());
    }

    #[Test]
    public function the_dashboard_and_the_rest_api_are_off(): void
    {
        $this->assertStringContainsString("'enabled' => env('THREAT_DETECTION_DASHBOARD', false)", $this->config());
        $this->assertStringContainsString("'enabled' => env('THREAT_DETECTION_API', false)", $this->config());
    }

    #[Test]
    public function the_scan_budget_is_eight_windows_of_eight_kilobytes(): void
    {
        $this->assertStringContainsString("'window_bytes' => env('THREAT_DETECTION_SCAN_WINDOW_BYTES', 8000)", $this->config());
        $this->assertStringContainsString("'window_overlap' => env('THREAT_DETECTION_SCAN_WINDOW_OVERLAP', 512)", $this->config());
        $this->assertStringContainsString("'max_windows' => env('THREAT_DETECTION_SCAN_MAX_WINDOWS', 8)", $this->config());
        $this->assertStringContainsString("'flag_oversized' => env('THREAT_DETECTION_SCAN_FLAG_OVERSIZED', true)", $this->config());
    }

    #[Test]
    public function redaction_is_on(): void
    {
        $this->assertStringContainsString("'enabled' => env('THREAT_DETECTION_REDACT', true)", $this->config());
    }
}
