<?php

namespace Dhanush167\ThreatDetection\Stats;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

/**
 * Since when the firewall has been watching.
 *
 * "Nothing would have been refused" is what a clean week looks like, and also
 * what a middleware that was never registered looks like. The log cannot tell
 * them apart, so the firewall leaves a mark on each day it records something.
 *
 * Kept in the database, not in the cache, where the next deployment's
 * `cache:clear` would make a month of watching look like none.
 */
final class WatchMarks
{
    public const DIMENSION = 'watching';

    /**
     * Leave today's mark. Cheap to call again: the cache remembers that it is
     * there. Never throws, and says nothing when the table has not been created:
     * only the readiness report reads the marks, and it says what is missing.
     */
    public function mark(): void
    {
        $key = 'threat-detection:watching:' . now()->utc()->format('Y-m-d');

        try {
            if (!Cache::add($key, 1, 86400)) {
                return;
            }
        } catch (\Throwable) {
            // Nothing to remember it with. A second mark on the same day does no harm.
        }

        try {
            DB::table('threat_stats_minute')->upsert(
                [['minute' => now()->utc()->format('Y-m-d H:i:00'), 'dimension' => self::DIMENSION, 'count' => 1]],
                ['minute', 'dimension'],
                ['count']
            );
        } catch (\Throwable) {
            // Try again in ten minutes, not with every detection and not only tomorrow.
            try {
                Cache::put($key, 1, 600);
            } catch (\Throwable) {
                // As above.
            }
        }
    }

    /**
     * The first and the last mark, or null when there is none.
     *
     * @return array{first: Carbon, last: Carbon}|null
     */
    public function span(): ?array
    {
        $row = DB::table('threat_stats_minute')
            ->where('dimension', self::DIMENSION)
            ->selectRaw('min(minute) as began, max(minute) as latest')
            ->first();

        if (!is_string($row?->began) || !is_string($row->latest)) {
            return null;
        }

        return ['first' => Carbon::parse($row->began, 'UTC'), 'last' => Carbon::parse($row->latest, 'UTC')];
    }
}
