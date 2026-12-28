<?php

namespace Dhanush167\ThreatDetection\Stats;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Rules\Findings;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * What the rollup recorded, as the dashboard and the metrics endpoint read it.
 */
final class TrafficReport
{
    public function available(): bool
    {
        try {
            return Schema::hasTable('threat_stats_minute');
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Each measure, summed into buckets of `$stepMinutes`, oldest first.
     *
     * @return array<int, array<string, int|string>>
     */
    public function series(int $hours = 24, int $stepMinutes = 5): array
    {
        if (!$this->available()) {
            return [];
        }

        $hours = max(1, min(168, $hours));
        $step = max(1, min(1440, $stepMinutes)) * 60;
        $since = now()->utc()->subHours($hours);

        $rows = DB::table('threat_stats_minute')
            ->where('minute', '>=', $since->format('Y-m-d H:i:00'))
            ->whereIn('dimension', StatsRollup::MEASURES)
            ->get(['minute', 'dimension', 'count']);

        $buckets = [];

        foreach ($rows as $row) {
            $start = intdiv(Carbon::parse($row->minute, 'UTC')->getTimestamp(), $step) * $step;
            $buckets[$start][$row->dimension] = ($buckets[$start][$row->dimension] ?? 0) + (int) $row->count;
        }

        ksort($buckets);

        $series = [];

        foreach ($buckets as $start => $counts) {
            $point = ['at' => Carbon::createFromTimestampUTC($start)->toIso8601String()];

            foreach (StatsRollup::MEASURES as $measure) {
                $point[$measure] = $counts[$measure] ?? 0;
            }

            $series[] = $point;
        }

        return $series;
    }

    /**
     * Each measure over the last `$minutes`.
     *
     * @return array<string, int>
     */
    public function window(int $minutes): array
    {
        $totals = array_fill_keys(StatsRollup::MEASURES, 0);

        if (!$this->available()) {
            return $totals;
        }

        $rows = DB::table('threat_stats_minute')
            ->where('minute', '>=', now()->utc()->subMinutes(max(1, $minutes))->format('Y-m-d H:i:00'))
            ->whereIn('dimension', StatsRollup::MEASURES)
            ->selectRaw('dimension, sum(count) as n')
            ->groupBy('dimension')
            ->pluck('n', 'dimension');

        foreach ($rows as $measure => $n) {
            $totals[$measure] = (int) $n;
        }

        return $totals;
    }

    /**
     * The rules that fired most over the last `$hours`, with their names.
     *
     * @return array<int, array{id: int, name: string, count: int}>
     */
    public function topRules(int $hours = 24, int $limit = 10): array
    {
        if (!$this->available()) {
            return [];
        }

        $rows = DB::table('threat_stats_minute')
            ->where('minute', '>=', now()->utc()->subHours(max(1, $hours))->format('Y-m-d H:i:00'))
            ->where('dimension', 'like', 'rule:%')
            ->selectRaw('dimension, sum(count) as n')
            ->groupBy('dimension')
            ->orderByDesc('n')
            ->limit(max(1, min(50, $limit)))
            ->get();

        $rules = (new PatternCatalogue)->rules();
        $top = [];

        foreach ($rows as $row) {
            $id = (int) substr((string) $row->dimension, 5);
            $top[] = ['id' => $id, 'name' => $rules->find($id)->name ?? Findings::nameFor($id) ?? $this->findingName($id), 'count' => (int) $row->n];
        }

        return $top;
    }

    /**
     * Running totals since the rollup began, for a metrics endpoint.
     *
     * @return array<string, int> measure (and `rule:<id>`) => total
     */
    public function totals(): array
    {
        if (!$this->available()) {
            return [];
        }

        return DB::table('threat_stats_minute')
            ->whereIn('minute', [StatsRollup::TOTALS_MINUTE, StatsRollup::FORMER_TOTALS_MINUTE])
            ->selectRaw('dimension, sum(count) as n')
            ->groupBy('dimension')
            ->pluck('n', 'dimension')
            ->map(fn ($n) => (int) $n)
            ->all();
    }

    /** When the rollup last finished a minute, or null if it never has. */
    public function lastRolledAt(): ?Carbon
    {
        $cursor = Cache::get(StatsRollup::CURSOR_KEY);

        return is_numeric($cursor) ? Carbon::createFromTimestampUTC(((int) $cursor + 1) * 60) : null;
    }

    private function findingName(int $id): string
    {
        $evasion = array_search($id, PatternCatalogue::evasionRuleIds(), true);

        return is_string($evasion) ? $evasion : 'Rule ' . $id;
    }
}
