<?php

namespace Dhanush167\ThreatDetection\Support;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;

/**
 * Logging that cannot throw.
 *
 * An unwritable log file is a common deployment mistake, and Monolog throws
 * when it cannot open its file. Inside a request that throw used to lose the
 * detection it was describing, or escape a catch and fail the application's
 * request — the one thing a passive detector must never do. Outside one it
 * turned finished work into failures: a queued write retried after it had
 * succeeded, a deleted rule reported as an error, every artisan command dying
 * at boot over a warning. The work is the record; the log line is a courtesy.
 *
 * Called through the facade's own info(), warning() and error(), so anything
 * that observes those calls observes these.
 */
trait LogsQuietly
{
    private const LOGGED_ONCE_GENERATION = 'threat-detection:logged-once:generation';

    /** @var array<string, true> what this process has already said through logOnce() */
    private static array $loggedOnce = [];

    /**
     * Say something at most once an hour, across requests.
     *
     * A warning about a lasting condition (a setting that is wrong, a cache that
     * cannot be written) used to be guarded by a static flag. Under PHP-FPM or
     * mod_php every request starts with fresh statics, so the warning was written
     * on every request: a log flood exactly when the operator is trying to read
     * the log. The cache remembers it across requests; if the cache is the thing
     * that is broken, it falls back to once per process.
     *
     * @param  array<string, mixed>  $context
     */
    protected static function logOnce(string $key, string $level, string $message, array $context = []): void
    {
        if (isset(self::$loggedOnce[$key])) {
            return;
        }

        self::$loggedOnce[$key] = true;

        try {
            // The generation moves on when the caches are flushed (tests, an Octane
            // reload), so a flush says everything again, as it always did.
            $generation = (int) Cache::get(self::LOGGED_ONCE_GENERATION, 0);

            if (!Cache::add('threat-detection:logged-once:' . $generation . ':' . sha1(static::class . '|' . $key), 1, 3600)) {
                return;
            }
        } catch (\Throwable) {
            // No cache to remember it in: once per process is the best there is.
        }

        self::logQuietly($level, $message, $context);
    }

    /** Forget what has been said, so it is said again: for tests and an Octane reload, never per request. */
    public static function flushLoggedOnce(): void
    {
        self::$loggedOnce = [];

        try {
            Cache::forever(self::LOGGED_ONCE_GENERATION, (int) Cache::get(self::LOGGED_ONCE_GENERATION, 0) + 1);
        } catch (\Throwable) {
            // Nothing to move on; the marks expire within the hour.
        }
    }

    /**
     * @param  array<string, mixed>  $context
     */
    protected static function logQuietly(string $level, string $message, array $context = []): void
    {
        try {
            match ($level) {
                'error' => Log::error($message, $context),
                'info' => Log::info($message, $context),
                default => Log::warning($message, $context),
            };
        } catch (\Throwable) {
            // Nothing else to tell, and nowhere to tell it.
        }
    }
}
