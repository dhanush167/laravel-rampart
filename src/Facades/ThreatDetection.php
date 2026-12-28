<?php

namespace Dhanush167\ThreatDetection\Facades;

use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Illuminate\Support\Facades\Facade;

/**
 * @method static void detectAndLogFromRequest(\Illuminate\Http\Request $request)
 * @method static array<int, array{0: string, 1: string, 2: string}> detectThreatPatterns(string $payload, string $source = 'default', bool $isAuthPath = false)
 * @method static array<int, array{label: string, threat_level: string, source: string, context: string, fingerprint?: string, variant?: string}> detectThreatPatternsWithContext(array<string, string> $segments, string $source = 'default', bool $isAuthPath = false)
 * @method static array<string, string> getDefaultThreatPatterns()
 * @method static \Dhanush167\ThreatDetection\Rules\Decision|null decisionFor(\Illuminate\Http\Request $request)
 * @method static string clientIp(\Illuminate\Http\Request $request)
 * @method static array<string, mixed> getIpStatistics(string $ip)
 * @method static array<int, array<string, mixed>> detectCoordinatedAttacks(int $timeWindowMinutes = 15, int $minIpCount = 3)
 * @method static array<int, array<string, mixed>> detectAttackCampaigns(int $hoursBack = 24)
 * @method static array<int, array<string, mixed>> detectRapidAttacks(int $minutesBack = 5, int $minThreshold = 10)
 * @method static array<string, int> getCorrelationSummary()
 * @method static bool isWhitelisted(string $ip)
 * @method static bool isBlocklisted(string $ip)
 * @method static int ddosRequestCount(string $ip)
 * @method static bool isDdosThresholdExceeded(string $ip)
 *
 * @see ThreatDetectionService
 */
class ThreatDetection extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'threat-detection';
    }
}
