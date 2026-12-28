<?php

namespace Dhanush167\ThreatDetection\Counters;

/**
 * Picks the counter backend for this deployment.
 *
 * `counters.driver`:
 *
 *   auto   The cache store when it is Redis, Memcached or another store with
 *          an atomic increment; otherwise APCu when it is loaded; otherwise
 *          nothing, and counting is switched off with a warning.
 *   cache  The default cache store whatever it is. For an operator who knows
 *          the file or database store is good enough for their traffic.
 *   apcu   APCu only.
 *   none   Counting off.
 *
 * There are two questions, because there are two kinds of counting.
 *
 * `resolve()` answers for what is counted on *every request* (the flood check,
 * the traffic statistics). That needs a fast, exact store or it is better left
 * off: a counter that loses updates undercounts exactly when it matters, and one
 * that costs several queries slows every page.
 *
 * `resolveForEvents()` answers for what is counted when *something happens*: a
 * failed login, a refused request, a 404, a hit on a rate limit the operator
 * configured. Those are few, and leaving them uncounted means no login lock and
 * no bans at all on Laravel's default cache. So where there is nothing better,
 * `auto` uses the file or database cache for them. A key must always be read and
 * written through the same one of the two.
 */
final class CounterStoreFactory
{
    /** Cache drivers that cannot count every request: too slow, not atomic, or not a store at all. */
    private const NOT_PER_REQUEST = ['file', 'database', 'null'];

    /** The backend for what is counted on every request, or null when there is none fit for it. */
    public static function resolve(): ?CounterStore
    {
        $mode = self::mode();

        if ($mode === 'none') {
            return null;
        }

        if ($mode === 'apcu') {
            return ApcuCounterStore::available() ? new ApcuCounterStore : null;
        }

        $driver = self::cacheDriver();

        if ($mode === 'cache') {
            return $driver === 'null' ? null : new CacheCounterStore($driver);
        }

        if (!in_array($driver, self::NOT_PER_REQUEST, true)) {
            return new CacheCounterStore($driver);
        }

        return ApcuCounterStore::available() ? new ApcuCounterStore : null;
    }

    /**
     * The backend for what is counted when something happens (failed logins,
     * strikes, scanners, configured rate limits, alerts), or null when the
     * operator switched counting off or there is no cache at all.
     */
    public static function resolveForEvents(): ?CounterStore
    {
        $store = self::resolve();

        if ($store !== null || self::mode() !== 'auto') {
            return $store;
        }

        $driver = self::cacheDriver();

        return $driver === 'null' ? null : new CacheCounterStore($driver);
    }

    /**
     * The cache store's *driver*, not its name. A store called `default` or
     * `sessions` can be backed by the file driver, and the name says nothing.
     */
    public static function cacheDriver(): string
    {
        $store = (string) config('cache.default');
        $driver = config("cache.stores.{$store}.driver");

        return is_string($driver) && $driver !== '' ? $driver : $store;
    }

    public static function mode(): string
    {
        $mode = strtolower((string) config('threat-detection.counters.driver', 'auto'));

        return in_array($mode, ['auto', 'cache', 'apcu', 'none'], true) ? $mode : 'auto';
    }

    /** Why requests are not being counted, for the log and for `doctor`. Null when they are. */
    public static function unavailableReason(): ?string
    {
        if (self::resolve() !== null) {
            return null;
        }

        return match (self::mode()) {
            'none' => 'counters.driver is set to none',
            'apcu' => 'counters.driver is apcu but the APCu extension is not enabled',
            default => "cache driver '" . self::cacheDriver() . "' " . (self::cacheDriver() === 'database' ? 'is too slow to count every request in' : 'does not support atomic increment') . ' and APCu is not enabled',
        };
    }
}
