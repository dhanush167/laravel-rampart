<?php

namespace Dhanush167\ThreatDetection\Counters;

/**
 * Counters in APCu: shared by every PHP process on one machine, atomic
 * (apcu_inc), and a few hundred nanoseconds instead of a network round trip.
 *
 * The scope is the host. With several web servers each one counts its own
 * share of the traffic, so a limit is effectively multiplied by the number of
 * servers. For one Apache box that is exactly right; for a fleet, use Redis.
 */
final class ApcuCounterStore implements CounterStore
{
    private readonly string $prefix;

    public function __construct()
    {
        // Two applications on one host share one APCu segment. The path keeps
        // their counters apart.
        $this->prefix = 'threat-detection:' . substr(sha1(base_path()), 0, 8) . ':counter:';
    }

    public static function available(): bool
    {
        return function_exists('apcu_enabled') && apcu_enabled();
    }

    public function hit(string $key, int $ttlSeconds): int
    {
        $full = $this->prefix . $key;

        // Fails harmlessly when another process created it first.
        apcu_add($full, 0, $ttlSeconds);

        $count = apcu_inc($full, 1, $success);

        // The entry can expire between add and inc. Start the window again
        // rather than report a count of nothing.
        if ($success === false || $count === false) {
            apcu_add($full, 1, $ttlSeconds);

            return 1;
        }

        return (int) $count;
    }

    public function get(string $key): int
    {
        $value = apcu_fetch($this->prefix . $key, $found);

        return $found ? (int) $value : 0;
    }

    public function forget(string $key): void
    {
        apcu_delete($this->prefix . $key);
    }

    public function name(): string
    {
        return 'apcu';
    }
}
