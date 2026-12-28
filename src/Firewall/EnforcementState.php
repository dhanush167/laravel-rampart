<?php

namespace Dhanush167\ThreatDetection\Firewall;

use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

/**
 * Whether this request is judged, and whether the judgement is acted on.
 *
 * Three configured modes (`firewall.mode`): off, monitor (the default: detect
 * and record, never refuse) and enforce. On top of that, a pause that anyone
 * with a shell can set in one command, because the moment a rule starts
 * refusing real customers is not the moment to be editing a config file and
 * waiting for a deploy.
 *
 * A pause makes `enforce` behave as `monitor`: nothing stops being detected or
 * recorded, requests just stop being refused. It lives in the cache so every
 * server sees it, and it can carry an expiry so it cannot be forgotten.
 */
final class EnforcementState
{
    use LogsQuietly;

    public const PAUSE_KEY = 'threat-detection:enforcement-paused';

    private static bool $invalidModeWarned = false;

    private static bool $pauseUnreadableWarned = false;

    /** The mode in the configuration: off, monitor or enforce. Anything else is monitor. */
    public function configured(): string
    {
        $mode = strtolower(trim((string) config('threat-detection.firewall.mode', 'monitor')));

        if (in_array($mode, ['off', 'monitor', 'enforce'], true)) {
            return $mode;
        }

        // A typo must not switch refusal on, and must not switch detection off.
        if (!self::$invalidModeWarned) {
            self::$invalidModeWarned = true;
            self::logOnce('invalid-mode', 'warning', "Threat detection: firewall.mode is '{$mode}', which is not off, monitor or enforce; using monitor.");
        }

        return 'monitor';
    }

    /**
     * What to do with this request: 'off', 'monitor' or 'enforce'.
     *
     * Enforcement is narrowed by `monitor_paths` and widened by `enforce_paths`
     * (monitor mode only), and a pause turns it into monitoring. The path lists
     * can only move a request towards the mode they name, so an encoded path
     * can be matched more often but never excused from enforcement it would
     * otherwise get: `monitor_paths` is matched on the raw path alone.
     */
    public function modeFor(Request $request): string
    {
        $configured = $this->configured();

        if ($configured === 'off') {
            return 'off';
        }

        $uri = ltrim($request->path(), '/');

        if ($configured === 'enforce') {
            if ($this->isPaused() || $this->onlyMonitors($uri)) {
                return 'monitor';
            }

            return 'enforce';
        }

        // Monitor: enforcement can be switched on for named areas only.
        if (!$this->isPaused() && $this->matches('enforce_paths', array_unique([$uri, rawurldecode($uri)]))) {
            return 'enforce';
        }

        return 'monitor';
    }

    /** Whether `monitor_paths` keeps enforcement away from this path (without its leading slash). */
    public function onlyMonitors(string $uri): bool
    {
        return $this->matches('monitor_paths', [$uri]);
    }

    public function isPaused(): bool
    {
        try {
            return Cache::has(self::PAUSE_KEY);
        } catch (\Throwable $e) {
            // If the switch cannot be read it cannot be trusted to be off, and a
            // switch that was thrown in an emergency must not be ignored because
            // the cache happened to be down. Err towards not refusing.
            if (!self::$pauseUnreadableWarned) {
                self::$pauseUnreadableWarned = true;
                self::logOnce('pause-unreadable', 'error', 'Threat detection: the enforcement pause cannot be read, so enforcement is paused until it can: ' . $e->getMessage());
            }

            return true;
        }
    }

    /**
     * Stop refusing requests (they are still detected and recorded).
     *
     * @param  int|null  $seconds  how long, or null until resume() is called
     */
    public function pause(?int $seconds = null): void
    {
        if ($seconds === null) {
            Cache::forever(self::PAUSE_KEY, time());

            return;
        }

        Cache::put(self::PAUSE_KEY, time(), $seconds);
    }

    public function resume(): void
    {
        Cache::forget(self::PAUSE_KEY);
    }

    /**
     * @param  array<int, string>  $spellings
     */
    private function matches(string $list, array $spellings): bool
    {
        foreach ((array) config("threat-detection.firewall.{$list}", []) as $pattern) {
            if (!is_string($pattern) || $pattern === '') {
                continue;
            }

            foreach ($spellings as $spelling) {
                if (fnmatch(ltrim($pattern, '/'), $spelling)) {
                    return true;
                }
            }
        }

        return false;
    }

    public static function flushCaches(): void
    {
        self::$invalidModeWarned = false;
        self::$pauseUnreadableWarned = false;
        self::flushLoggedOnce();
    }
}
