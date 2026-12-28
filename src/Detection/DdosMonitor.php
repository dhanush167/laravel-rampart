<?php

namespace Dhanush167\ThreatDetection\Detection;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Counts requests per IP in a sliding window and says when one is a flood.
 *
 * Needs a cache driver with an atomic increment (redis, memcached); on `file`,
 * `database` and `null` it is switched off, and says so once.
 */
class DdosMonitor
{
    use LogsQuietly;

    private int $threshold;

    private int $windowSeconds;

    public function __construct()
    {
        // Both have a floor of 1. A threshold of 0 or below makes every single
        // request a flood; a window of 0 or below expires the counter as fast
        // as it is written, so nothing is ever counted. Neither is a setting
        // anyone means, and both are silent when they happen.
        //
        // Read here, in the constructor, which runs while the container builds
        // the middleware and so before the try/catch that keeps the detector
        // passive: hence the tolerant parsing in intSetting().
        $this->threshold = self::intSetting('threat-detection.ddos.threshold', 100, 1);
        $this->windowSeconds = self::intSetting('threat-detection.ddos.window', 60, 1);
    }

    public function threshold(): int
    {
        return $this->threshold;
    }

    public function windowSeconds(): int
    {
        return $this->windowSeconds;
    }

    /** @var array<string, bool> Settings already reported as unusable */
    private static array $badSettingWarned = [];

    private static bool $ddosCacheWarned = false;

    /**
     * An integer setting, or the default if the configured value is not a
     * number.
     *
     * These land in typed int properties, and this constructor runs while the
     * container is building the middleware — before handle(), so the
     * try/catch that keeps the detector passive is not yet on the stack. A
     * plain assignment therefore turned a mistyped .env value into a
     * TypeError on *every* request to the application.
     *
     * Values from .env arrive as strings, so "300" has to keep working and
     * only genuine nonsense ("1k", "300/min", a stray quote) may fall back.
     * Falling back is announced once per process: a threshold that silently
     * reverted to the default would be its own kind of surprise.
     */
    private static function intSetting(string $key, int $default, ?int $minimum = null): int
    {
        $value = config($key, $default);

        if (!is_numeric($value)) {
            self::warnAboutSetting(
                $key,
                "config('{$key}') is not a number, so the default of {$default} is being used. "
                . 'Check the matching THREAT_DETECTION_* value in your .env.'
            );

            return $default;
        }

        $value = (int) $value;

        if ($minimum !== null && $value < $minimum) {
            self::warnAboutSetting(
                $key,
                "config('{$key}') is {$value}, which is below the minimum of {$minimum}; "
                . "using {$minimum} instead."
            );

            return $minimum;
        }

        return $value;
    }

    private static function warnAboutSetting(string $key, string $message): void
    {
        if (isset(self::$badSettingWarned[$key])) {
            return;
        }

        self::$badSettingWarned[$key] = true;
        self::logOnce('bad-setting:' . $key, 'warning', 'Threat detection: ' . $message);
    }

    /**
     * The IP's request count in the current DDoS window — a read-only peek at
     * the counter the detection middleware maintains, so it never inflates
     * the count it reports. Counts only requests that reached detection
     * (skip_paths / whitelisted / disabled requests are never counted), and
     * stays 0 on cache drivers where DDoS detection is disabled.
     */
    public function requestCount(string $ip): int
    {
        try {
            return CounterStoreFactory::resolve()?->get($this->counterKey($ip)) ?? 0;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Whether the IP is over the configured DDoS threshold right now.
     *
     * Read-only counterpart of the internal flood check, for operators who
     * want to refuse over-threshold clients (e.g. a 429 with Retry-After)
     * from their own middleware — the package itself never refuses.
     */
    public function isOverThreshold(string $ip): bool
    {
        return $this->requestCount($ip) > $this->threshold;
    }

    public function record(string $ip): bool
    {
        $store = CounterStoreFactory::resolve();

        if ($store === null) {
            if (!self::$ddosCacheWarned) {
                $reason = CounterStoreFactory::unavailableReason();
                self::logOnce('no-counters', 'warning', "Threat detection: DDoS detection is disabled because {$reason}. "
                    . 'Use redis or memcached, or enable APCu.');
                self::$ddosCacheWarned = true;
            }

            return false;
        }

        try {
            return $store->hit($this->counterKey($ip), $this->windowSeconds) > $this->threshold;
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection DDoS check failed: ' . $e->getMessage());

            return false;
        }
    }

    /**
     * Counted by network, not by single address: an IPv6 client owns a /64.
     */
    private function counterKey(string $ip): string
    {
        return 'ddos:' . ClientIpResolver::actorKey($ip);
    }

    /** Forget which warnings were already given, so they can be given again. */
    public static function flushCaches(): void
    {
        self::$ddosCacheWarned = false;
        self::$badSettingWarned = [];
        self::flushLoggedOnce();
    }
}
