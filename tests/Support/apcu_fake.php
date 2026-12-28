<?php

/*
 * An in-memory stand-in for the four APCu functions ApcuCounterStore calls,
 * defined in the store's own namespace so PHP resolves the calls here first.
 *
 * Loaded only where the real extension cannot count, so a machine that has APCu
 * exercises the real thing instead. Installed is not enough: with apc.enable_cli=0
 * (the default, and what GitHub Actions has) its functions exist and do nothing.
 */

namespace Dhanush167\ThreatDetection\Counters;

if (!\function_exists('apcu_enabled') || !\apcu_enabled()) {
    final class FakeApcu
    {
        /** @var array<string, array{0: int, 1: int}> value, expires-at */
        public static array $data = [];

        public static function live(string $key): bool
        {
            return isset(self::$data[$key]) && (self::$data[$key][1] === 0 || self::$data[$key][1] > time());
        }
    }

    function apcu_add(string $key, mixed $value, int $ttl = 0): bool
    {
        if (FakeApcu::live($key)) {
            return false;
        }

        FakeApcu::$data[$key] = [(int) $value, $ttl > 0 ? time() + $ttl : 0];

        return true;
    }

    function apcu_inc(string $key, int $step = 1, ?bool &$success = null): int|false
    {
        if (!FakeApcu::live($key)) {
            $success = false;

            return false;
        }

        $success = true;

        return FakeApcu::$data[$key][0] += $step;
    }

    function apcu_delete(string $key): bool
    {
        $existed = isset(FakeApcu::$data[$key]);
        unset(FakeApcu::$data[$key]);

        return $existed;
    }

    function apcu_fetch(string $key, ?bool &$found = null): mixed
    {
        $found = FakeApcu::live($key);

        return $found ? FakeApcu::$data[$key][0] : false;
    }
}
