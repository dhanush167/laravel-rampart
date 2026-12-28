<?php

namespace Dhanush167\ThreatDetection\Stats;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Counting what the firewall sees, without costing the request anything.
 *
 * The firewall asks "was it refused?" for every request, and the question that
 * follows ("how many were?") is the dashboard's. Writing that to the database
 * per request is out of the question, and even a counter increment is a network
 * round trip on Redis. So nothing is counted *in* the request: measures are
 * collected in memory and written to the counter backend once, from the
 * terminating callback, after the response has gone. A scheduled rollup
 * (threat-detection:rollup) then reads a finished minute and writes it to the
 * database in one batch.
 *
 * Measures are a small fixed set plus one per rule that fired, so the number of
 * counters is bounded by the rules, never by what an attacker sends.
 */
final class TrafficStats
{
    use LogsQuietly;

    /** How long a minute's counters live: long enough for the rollup to be late. */
    public const COUNTER_SECONDS = 1200;

    /** @var array<int, array<string, true>> minute index => measures seen in it */
    private array $pending = [];

    private bool $registered = false;

    public function enabled(): bool
    {
        return filter_var(config('threat-detection.stats.enabled', true), FILTER_VALIDATE_BOOLEAN);
    }

    /** One more of a measure, in the current minute. Written after the response. */
    public function count(string $measure): void
    {
        if (!$this->enabled()) {
            return;
        }

        $this->pending[intdiv(now()->getTimestamp(), 60)][$measure] = true;

        if (!$this->registered) {
            $this->registered = true;
            app()->terminating(fn () => $this->flush());
        }
    }

    /** Write what was collected. Public for tests and for a process that never terminates. */
    public function flush(): void
    {
        $pending = $this->pending;
        $this->pending = [];
        $this->registered = false;

        try {
            $counters = CounterStoreFactory::resolve();

            if ($counters === null) {
                return;
            }

            foreach ($pending as $minute => $measures) {
                foreach (array_keys($measures) as $measure) {
                    $counters->hit(self::key($minute, $measure), self::COUNTER_SECONDS);
                }
            }
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: traffic statistics could not be written: ' . $e->getMessage());
        }
    }

    public static function key(int $minuteIndex, string $measure): string
    {
        return "st:{$minuteIndex}:{$measure}";
    }
}
