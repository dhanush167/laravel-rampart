<?php

namespace Dhanush167\ThreatDetection\Services;

/**
 * Personal-data patterns for one country, switched on by name.
 *
 * Identifiers like these are only meaningful where they are issued: a ten-digit
 * run is a mobile number in one country and an order id in the next. So they
 * ship as packs the operator opts into, not as defaults for everyone.
 *
 * A pack is a set of custom patterns in the array form (label, level, optional
 * checksum validator), merged under the operator's own `custom_patterns`, so an
 * entry of theirs for the same regex wins. The labels of an enabled pack are
 * also redacted from stored payloads.
 *
 * To add a country, add an entry to PACKS and a line to `regional_packs` in the
 * config.
 */
final class RegionalPacks
{
    /**
     * @var array<string, array<string, array{label: string, level: string, validator?: string}>>
     */
    private const PACKS = [
        'india' => [
            // Any 12 digits matches; only a run that also passes the Verhoeff
            // checksum is an Aadhaar number.
            '/\b\d{12}\b(?!\s*\d)/' => ['label' => 'Aadhaar Number Detected', 'level' => 'high', 'validator' => 'verhoeff'],
            '/\b[A-Z]{5}[0-9]{4}[A-Z]\b/' => ['label' => 'PAN Number Detected', 'level' => 'high'],
            '/\b[6-9]\d{9}\b/' => ['label' => 'Mobile Number Detected', 'level' => 'low'],
            '/\b\d{9,18}\b(?!\s*\d)/' => ['label' => 'Bank Account Number Detected', 'level' => 'high'],
            '/\b[A-Z]{4}0[A-Z0-9]{6}\b/' => ['label' => 'IFSC Code Detected', 'level' => 'low'],
        ],
    ];

    /** @return array<int, string> The names of the packs the operator has switched on. */
    public static function enabled(): array
    {
        $configured = (array) config('threat-detection.regional_packs', []);
        $enabled = [];

        foreach (array_keys(self::PACKS) as $pack) {
            if (filter_var($configured[$pack] ?? false, FILTER_VALIDATE_BOOLEAN)) {
                $enabled[] = $pack;
            }
        }

        return $enabled;
    }

    /**
     * The patterns of every enabled pack, in the form `custom_patterns` takes.
     *
     * @return array<string, array{label: string, level: string, validator?: string}>
     */
    public static function patterns(): array
    {
        $patterns = [];

        foreach (self::enabled() as $pack) {
            $patterns += self::PACKS[$pack];
        }

        return $patterns;
    }

    /** @return array<int, string> Labels of every enabled pack's patterns. */
    public static function labels(): array
    {
        return array_values(array_unique(array_column(self::patterns(), 'label')));
    }
}
