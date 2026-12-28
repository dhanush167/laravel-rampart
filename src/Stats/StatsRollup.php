<?php

namespace Dhanush167\ThreatDetection\Stats;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Rules\Findings;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Finished minutes, from the counter backend into the database.
 *
 * Run every minute by the scheduler. It rolls up every minute that has ended
 * since it last ran, up to a quarter of an hour back (the counters do not live
 * longer than that), and never the minute in progress.
 *
 * Re-running it is harmless. A minute's rows are *set*, not added to, and the
 * running totals move by the difference from what the minute held before, so a
 * rollup that runs twice for the same minute, or one that lost its place, does
 * not count it twice.
 */
final class StatsRollup
{
    public const CURSOR_KEY = 'threat-detection:stats-cursor';

    /** The fixed measures. Everything else is `rule:<id>`. */
    public const MEASURES = ['requests', 'detected', 'blocked', 'banned', 'limited', 'would_block'];

    /**
     * The minute a running total is stored under. The day before will not do: a TIMESTAMP
     * in MySQL and MariaDB starts at 1970-01-01 00:00:01, and that is in UTC.
     */
    public const TOTALS_MINUTE = '1970-01-02 00:00:00';

    /** Where earlier versions stored them. TrafficReport::totals() adds the two. */
    public const FORMER_TOTALS_MINUTE = '1970-01-01 00:00:00';

    /** How many minutes back a late rollup will go. */
    private const CATCH_UP = 14;

    /**
     * @return int how many minutes were rolled up
     */
    public function run(): int
    {
        $counters = CounterStoreFactory::resolve();

        if ($counters === null || !Schema::hasTable('threat_stats_minute')) {
            return 0;
        }

        $current = intdiv(now()->getTimestamp(), 60);
        $last = Cache::get(self::CURSOR_KEY);
        $from = is_numeric($last) ? max((int) $last + 1, $current - self::CATCH_UP) : $current - 1;
        $measures = $this->measures();
        $done = 0;

        for ($minute = $from; $minute < $current; $minute++) {
            $rows = [];

            foreach ($measures as $measure) {
                $count = $counters->get(TrafficStats::key($minute, $measure));

                if ($count > 0) {
                    $rows[$measure] = $count;
                }
            }

            $this->store($minute, $rows);
            Cache::forever(self::CURSOR_KEY, $minute);
            $done++;
        }

        return $done;
    }

    /**
     * @param  array<string, int>  $rows  measure => count for the minute
     */
    private function store(int $minute, array $rows): void
    {
        if ($rows === []) {
            return;
        }

        $at = Carbon::createFromTimestampUTC($minute * 60)->format('Y-m-d H:i:00');

        DB::transaction(function () use ($at, $rows): void {
            $before = DB::table('threat_stats_minute')->where('minute', $at)->pluck('count', 'dimension')->all();
            $totals = DB::table('threat_stats_minute')->where('minute', self::TOTALS_MINUTE)->whereIn('dimension', array_keys($rows))->pluck('count', 'dimension')->all();

            $minuteRows = [];
            $totalRows = [];

            foreach ($rows as $measure => $count) {
                $minuteRows[] = ['minute' => $at, 'dimension' => $measure, 'count' => $count];
                $totalRows[] = ['minute' => self::TOTALS_MINUTE, 'dimension' => $measure, 'count' => (int) ($totals[$measure] ?? 0) + $count - (int) ($before[$measure] ?? 0)];
            }

            // The minute is written again although it stays the same. In a table made by MySQL
            // before 8 or MariaDB before 10.10 it would otherwise move to the current time by
            // itself, as soon as the count beside it changes.
            DB::table('threat_stats_minute')->upsert($minuteRows, ['minute', 'dimension'], ['count', 'minute']);
            DB::table('threat_stats_minute')->upsert($totalRows, ['minute', 'dimension'], ['count', 'minute']);
        });
    }

    /**
     * Every measure that can have a counter: the fixed ones, and a `rule:<id>` for
     * each rule and each finding that is not a rule.
     *
     * @return array<int, string>
     */
    private function measures(): array
    {
        $measures = self::MEASURES;

        foreach ((new PatternCatalogue)->rules()->all() as $rule) {
            $measures[] = "rule:{$rule->id}";
        }

        // The encoding-evasion checks are not in the rule set, but a request's
        // decision carries their ids like any other; left out, they were counted
        // and then never read.
        foreach ([...array_values(PatternCatalogue::evasionRuleIds()), ...Findings::ids()] as $id) {
            $measures[] = "rule:{$id}";
        }

        return $measures;
    }

    /** Drop rows older than the retention. Returns how many. */
    public function purge(?int $days = null): int
    {
        if (!Schema::hasTable('threat_stats_minute')) {
            return 0;
        }

        $days ??= (int) config('threat-detection.stats.retention_days', 30);

        return DB::table('threat_stats_minute')
            ->where('minute', '>', self::TOTALS_MINUTE)
            // One row a day, and the oldest is the answer to "since when".
            ->where('dimension', '!=', WatchMarks::DIMENSION)
            ->where('minute', '<', now()->utc()->subDays(max(1, $days))->format('Y-m-d H:i:00'))
            ->delete();
    }
}
