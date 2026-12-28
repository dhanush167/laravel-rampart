<?php

namespace Dhanush167\ThreatDetection\Rules;

/**
 * Ids for the detections that are not a regex.
 *
 * A rule has an id because a regex has an identity. A probe for /.env, a
 * scanner's user agent, an oversized body or an upload with a PHP extension is
 * found by other means, but it is as much a finding as a rule match: it is
 * stored, excluded and counted, so it needs something stable to be called.
 * They live in the 910000 block, away from the regex rules.
 *
 * Like rule ids, these are permanent.
 */
final class Findings
{
    /** @var array<string, int> */
    private const BY_LABEL = [
        'Oversized Request Segment' => 910001,
        'Pattern Evaluation Failure' => 910002,
        'Host Header Mismatch' => 910003,
        'SSRF Obfuscated Address' => 910004,
        'Executable Upload' => 910010,
        'Executable Upload (server configuration file)' => 910011,
        'Executable Upload (program)' => 910012,
        'Double Extension Upload' => 910013,
        'PHP Code in Upload' => 910014,
        'SVG Script Upload' => 910015,
        'Excessive Requests' => 910020,
        'Rate Limit Exceeded' => 910050,
        'Login Locked' => 910051,
        'Brute Force Login Attempt' => 910052,
        'Credential Stuffing' => 910053,
        'Distributed Login Attack' => 910054,
        'Scanner Behaviour' => 910055,
    ];

    /** @var array<string, int> a finding whose label comes from configuration is known by where it came from */
    private const BY_SOURCE = [
        'probe' => 910030,
        'user-agent' => 910040,
    ];

    /**
     * Every id a finding can have, by-source ones included.
     *
     * @return array<int, int>
     */
    public static function ids(): array
    {
        return array_values(array_unique([...array_values(self::BY_LABEL), ...array_values(self::BY_SOURCE)]));
    }

    /** What a finding id is called, for a report. */
    public static function nameFor(int $id): ?string
    {
        $label = array_search($id, self::BY_LABEL, true);

        if (is_string($label)) {
            return $label;
        }

        return match ($id) {
            self::BY_SOURCE['probe'] => 'Probe for a known path',
            self::BY_SOURCE['user-agent'] => 'Scanner or bot User-Agent',
            default => null,
        };
    }

    public static function idFor(string $label, string $source): ?int
    {
        return self::BY_LABEL[$label] ?? self::BY_SOURCE[$source] ?? null;
    }
}
