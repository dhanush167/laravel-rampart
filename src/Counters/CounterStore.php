<?php

namespace Dhanush167\ThreatDetection\Counters;

/**
 * A counter that survives from one request to the next and can be incremented
 * by many requests at once without losing updates.
 *
 * It is the one piece of shared state the firewall needs on the hot path:
 * flood counts today, rate-limit buckets and strike counts later. Keeping it
 * behind an interface means the choice of Redis, Memcached or APCu is a
 * deployment decision, not something the callers know about.
 */
interface CounterStore
{
    /**
     * Add one to the counter and return the new value.
     *
     * The first hit starts the window: the counter expires $ttlSeconds after
     * it was created, and later hits do not extend it (a fixed window, so a
     * client cannot keep its own counter alive by staying under a limit).
     */
    public function hit(string $key, int $ttlSeconds): int;

    /** The current value, without changing it. Zero when there is none. */
    public function get(string $key): int;

    /** Drop a counter, so the next hit starts a new window. A no-op when there is none. */
    public function forget(string $key): void;

    /** A short name for the backend, for `doctor` and log lines. */
    public function name(): string;
}
