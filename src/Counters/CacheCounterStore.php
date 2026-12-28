<?php

namespace Dhanush167\ThreatDetection\Counters;

use Illuminate\Support\Facades\Cache;

/**
 * Counters in the application's cache store.
 *
 * Exact on Redis and Memcached, where increment is a single atomic command, on
 * the array store used in tests, and on the database store, which increments
 * under a row lock (correct, but several queries a time). On the file store
 * increment is a read and then a write, so hits that land together can be
 * counted as one: a burst is undercounted, never overcounted. The *first* hit is
 * exact everywhere, because add() is atomic on every store.
 */
final class CacheCounterStore implements CounterStore
{
    public const PREFIX = 'threat-detection:counter:';

    public function __construct(private readonly string $driver) {}

    public function hit(string $key, int $ttlSeconds): int
    {
        $full = self::PREFIX . $key;

        if (Cache::add($full, 1, now()->addSeconds($ttlSeconds))) {
            return 1;
        }

        $count = (int) Cache::increment($full);

        // The entry expired between the two. Redis and the file store then create
        // it again with no expiry at all, which would make a five-minute login
        // lock permanent, so start the window again.
        if ($count <= 1) {
            Cache::put($full, 1, now()->addSeconds($ttlSeconds));

            return 1;
        }

        return $count;
    }

    public function get(string $key): int
    {
        return (int) Cache::get(self::PREFIX . $key, 0);
    }

    public function forget(string $key): void
    {
        Cache::forget(self::PREFIX . $key);
    }

    public function name(): string
    {
        return 'cache:' . $this->driver;
    }
}
