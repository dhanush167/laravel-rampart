<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;

/**
 * A sliding-window rate limit on the counter backend.
 *
 * A fixed window ("100 a minute, reset on the minute") lets a client send 100
 * requests in the last second of one minute and 100 in the first second of the
 * next: twice the limit, back to back. The window here slides. It keeps the
 * count of the current window and of the one before, and weights the earlier by
 * how much of it still overlaps the last `$window` seconds:
 *
 *     used = current + previous * (1 - elapsed / window)
 *
 * which is exact for evenly spread traffic and never more than a request or two
 * out for bursty traffic, at the cost of two counters instead of a log of every
 * request.
 *
 * Every request is counted, including those that are refused, so a client that
 * keeps hammering stays limited until it stops; one that backs off for a window
 * is clear.
 *
 * Needs a counter backend. Without one nothing can be counted and nothing is
 * limited: `attempt()` returns null, and callers treat that as "allowed".
 */
final class SlidingWindow
{
    /**
     * Count one request against a key, and say where that leaves the client.
     *
     * @return Allowance|null null when there is no counter backend to count with
     */
    public function attempt(string $key, int $limit, int $window): ?Allowance
    {
        $store = CounterStoreFactory::resolveForEvents();

        if ($store === null || $window < 1 || $limit < 1) {
            return null;
        }

        $now = now()->getTimestamp();
        $index = intdiv($now, $window);
        $elapsed = $now - $index * $window;

        // Two windows' worth of life, so the previous one is still there to weigh.
        $current = $store->hit("rl:{$key}:{$index}", $window * 2);
        $previous = $store->get("rl:{$key}:" . ($index - 1));

        $used = $current + $previous * (1 - $elapsed / $window);

        return new Allowance($limit, $used, $this->retryAfter($limit, $window, $elapsed, $current, $previous));
    }

    /**
     * Where a key stands, without counting anything: the estimate `attempt()`
     * would have used. Null when there is no counter backend.
     */
    public function peek(string $key, int $window): ?float
    {
        $store = CounterStoreFactory::resolveForEvents();

        if ($store === null || $window < 1) {
            return null;
        }

        $now = now()->getTimestamp();
        $index = intdiv($now, $window);
        $elapsed = $now - $index * $window;

        return $store->get("rl:{$key}:{$index}") + $store->get("rl:{$key}:" . ($index - 1)) * (1 - $elapsed / $window);
    }

    /**
     * Seconds until the estimate would fall back to the limit if the client
     * stopped now. Solving `used <= limit` for time, in this window if the
     * count allows it and in the next if not.
     */
    private function retryAfter(int $limit, int $window, int $elapsed, int $current, int $previous): int
    {
        if ($current + $previous * (1 - $elapsed / $window) <= $limit) {
            return 0;
        }

        // Still within this window: only the earlier window's weight is falling.
        if ($current <= $limit && $previous > 0) {
            $needed = $window * (1 - ($limit - $current) / $previous);

            return (int) max(1, min($window, ceil($needed - $elapsed)));
        }

        // The current window alone is over the limit. It ends in (window - elapsed)
        // seconds and then decays as the previous window does.
        $untilNext = $window - $elapsed;
        $decay = $current > 0 ? $window * (1 - $limit / $current) : 0;

        return (int) max(1, min($window * 2, ceil($untilNext + $decay)));
    }
}
