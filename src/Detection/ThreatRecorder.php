<?php

namespace Dhanush167\ThreatDetection\Detection;

use Dhanush167\ThreatDetection\Jobs\NameThreatLogUser;
use Dhanush167\ThreatDetection\Jobs\StoreThreatLog;
use Dhanush167\ThreatDetection\Notifications\ThreatAlertSlack;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Contracts\Bus\Dispatcher as BusDispatcher;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Writes detections down, and remembers that it did.
 *
 * Owns the database insert (or the queue job), the five-minute "already logged
 * this IP and type" mark that keeps a flood from becoming a write per request,
 * the Slack alert, and the one-time operator-facing explanation of why a write
 * or the cache failed. Every dependency it has can be down; none of those
 * failures may cost the application its request.
 */
class ThreatRecorder
{
    use LogsQuietly;

    public function __construct(private Redactor $redactor) {}

    private static bool $queueFailureWarned = false;

    /** @var bool Whether a write failure has already been explained this process */
    private static bool $writeFailureWarned = false;

    private static bool $cacheFailureWarned = false;

    /**
     * @param  array<int, string>  $types
     */
    private function markTypesLogged(string $ip, array $types): void
    {
        foreach ($types as $type) {
            $this->markAsLogged($ip, $type);
        }
    }

    /**
     * Whether this IP and type were recorded in the last five minutes.
     *
     * An unreachable cache answers "no". Unguarded, the exception ended
     * detection for the request — for every request, while the cache was
     * down. Without dedup a repeated attack is recorded more than once,
     * which is the direction a detector can afford.
     */
    public function isRecentlyLogged(string $ip, string $type): bool
    {
        try {
            return Cache::has(self::loggedKey($ip, $type));
        } catch (\Throwable $e) {
            $this->reportCacheFailure($e);

            return false;
        }
    }

    public function markAsLogged(string $ip, string $type): void
    {
        try {
            Cache::put(self::loggedKey($ip, $type), true, now()->addMinutes(5));
        } catch (\Throwable $e) {
            $this->reportCacheFailure($e);
        }
    }

    private function reportCacheFailure(\Throwable $e): void
    {
        if (self::$cacheFailureWarned) {
            return;
        }

        self::$cacheFailureWarned = true;
        self::logOnce('cache-failure', 'warning', 'Threat detection: the cache cannot be reached, so deduplication is off and repeated '
            . 'detections are each recorded until it is back: ' . $this->redactor->storable($e->getMessage()));
    }

    /**
     * The dedup mark's cache key. Public so a test can look for the mark.
     *
     * Memcached's text protocol refuses a key containing whitespace or longer
     * than 250 bytes, and every type contains a space ("[query] SQL Injection
     * UNION"). There every read and write of the mark failed silently, so
     * dedup never engaged: a row, and an alert, for every attacking request
     * instead of one per five minutes. On memcached the key is hashed; other
     * stores keep the readable key they have always had.
     */
    public static function loggedKey(string $ip, string $type): string
    {
        // By the client's network, as every counter is: an IPv6 /64 is one
        // subscriber, and keyed on the full address a client that changes address
        // on every request got a row (an INSERT) for every request. Prefixed, so
        // it cannot collide with the application's own cache keys.
        $key = 'threat-detection:logged:' . ClientIpResolver::actorKey($ip) . ':' . $type;
        $driver = config('cache.stores.' . config('cache.default') . '.driver');

        return $driver === 'memcached' ? 'threat-detection:logged:' . sha1($key) : $key;
    }

    /**
     * Explain a failed write once, in words an operator can act on.
     *
     * A failed insert is invisible from the outside: the middleware swallows it
     * to keep the detector passive, so the dashboard simply stays empty — which
     * reads as "no threats" rather than "nothing is being recorded". The most
     * common cause is an out-of-date table: confidence scoring (v1.2.0) and
     * false-positive tracking added columns in a separate migration, and an
     * app that upgraded the package without publishing and running it drops
     * every single detection while logging only a raw SQL error.
     */
    public function reportWriteFailure(\Throwable $e): void
    {
        if (self::$writeFailureWarned) {
            return;
        }
        self::$writeFailureWarned = true;

        // A query exception quotes its bound values, and those are request
        // data. Unescaped, they would put an attacker's control sequences
        // into laravel.log for whoever tails it.
        $message = $this->redactor->storable($e->getMessage());
        $table = config('threat-detection.table_name', 'threat_logs');

        if (preg_match('/(no column named|has no column|unknown column|column not found|no such column)/i', $message)) {
            self::logOnce('write-failure:missing-column', 'error',
                "Threat detection: the '{$table}' table is missing a column, so NO threats are being recorded. "
                . 'Run: php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate. '
                . "Original error: {$message}"
            );

            return;
        }

        self::logOnce('write-failure', 'error',
            "Threat detection: writing to '{$table}' failed, so threats are not being recorded. "
            . "Original error: {$message}"
        );
    }

    /**
     * Hand a write to the queue it is configured for, or report that it could not be.
     *
     * Through the bus dispatcher rather than dispatch(), whose PendingDispatch
     * pushes from its destructor — outside any try around the call.
     */
    private function pushToQueue(StoreThreatLog|NameThreatLogUser $job): bool
    {
        $connection = config('threat-detection.queue.connection');

        if ($connection) {
            $job->onConnection($connection);
        }

        $job->onQueue(config('threat-detection.queue.queue', 'default'));

        try {
            app(BusDispatcher::class)->dispatch($job);

            return true;
        } catch (\Throwable $e) {
            if (!self::$queueFailureWarned) {
                self::$queueFailureWarned = true;
                self::logOnce('queue-failure', 'warning', 'Threat detection: the queue cannot take threat writes, so they are written directly '
                    . 'until it can: ' . $this->redactor->storable($e->getMessage()));
            }

            return false;
        }
    }

    private function sendNotifications(string $ip, string $url, string $type, string $level, string $userAgent): void
    {
        try {
            $webhookUrl = config('threat-detection.notifications.slack_webhook');
            if (!$webhookUrl) {
                return;
            }

            ThreatAlertSlack::send($webhookUrl, [
                'ip_address' => $ip,
                'url' => $url,
                'type' => $type,
                'threat_level' => $level,
                'action_taken' => 'logged',
                'user_agent' => $userAgent,
            ]);
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Failed to send threat notification: ' . $e->getMessage());
        }
    }

    /**
     * Write one request's detections in a single INSERT, or hand them to the
     * queue when it is on.
     *
     * The five-minute dedup mark is set only once the rows are safely written
     * (or safely queued), so a failed write does not silently mute a threat. A
     * failing INSERT throws, and the middleware catches it; the types are then
     * not marked and will be retried. The webhook URL is not put in the job: it
     * would be written to the queue store, and to failed_jobs when a job fails,
     * so the job reads it from config when it runs.
     *
     * @param  array<int, array<string, mixed>>  $rows  the rows to insert
     * @param  array<int, string>  $types  their types, marked as logged afterwards
     * @param  array{url: string, user_agent: string}|null  $notify  set when a Slack alert is wanted
     * @param  array<int, string>  $logLines  the lines for laravel.log, written with the rows
     * @param  bool  $defer  write after the response has been sent (HTTP requests only), so the
     *                       visitor never waits for the INSERT or the webhook. Ignored when any row
     *                       is high severity: see below.
     */
    public function store(string $ip, array $rows, array $types, ?array $notify = null, bool $defer = false, bool $refused = false, array $logLines = []): void
    {
        // Rows keep every column until they are written: whether the table has the
        // rule columns is a question for the database, and asking it here made a
        // deferred write open a connection before the response all the same.

        $alert = $notify === null ? null : [
            'ip_address' => $ip,
            'url' => $notify['url'],
            'type' => $rows[0]['type'],
            'threat_level' => $rows[0]['threat_level'],
            'action_taken' => 'logged',
            'user_agent' => $notify['user_agent'],
        ];

        $queued = false;

        if (config('threat-detection.queue.enabled', false)) {
            self::logLines($logLines);

            $queued = $this->pushToQueue(new StoreThreatLog($rows, $alert !== null ? ['alert_data' => $alert] : null));

            // Queued jobs retry on failure, so these count as logged.
            if ($queued) {
                $this->markTypesLogged($ip, $types);
            }
        }

        if ($queued) {
            return;
        }

        // Written here without a queue, and when the queue could not take the
        // job: the rows went nowhere else, so a failed push used to lose the
        // detection outright.
        // High severity is never deferred. A request that kills the process
        // (a fatal error, exit(), memory exhaustion) never reaches the
        // terminating callbacks, and the requests an attacker most wants
        // unrecorded are exactly the ones that try to. Probes, scanners and
        // bots are the volume, and they are medium and low; the rare high
        // detection is written before the application runs.
        //
        // Unless the request is being refused: then the application never runs,
        // nothing can kill the process before the response, and an attacker
        // sending attacks would otherwise make every refusal wait for a write.
        if ($defer && (!$this->hasHighSeverity($rows) || $refused)) {
            // After the response, with the failure handled here: there is no
            // middleware left to catch it, and a throw from a terminating
            // callback would surface in the server's error log as the
            // application's own fault.
            //
            // Once only: the framework never clears its terminating callbacks,
            // so in a process that serves more than one request (Octane, a
            // test) each terminate would run every earlier one again and
            // write the same rows twice.
            $done = false;

            app()->terminating(function () use (&$done, $ip, $rows, $types, $alert, $logLines): void {
                if ($done) {
                    return;
                }

                $done = true;
                self::logLines($logLines);

                try {
                    $this->writeNow($ip, $rows, $types, $alert);
                } catch (\Throwable $e) {
                    self::logQuietly('error', 'ThreatDetectionMiddleware Error: ' . $e->getMessage());
                }
            });

            return;
        }

        self::logLines($logLines);
        $this->writeNow($ip, $rows, $types, $alert);
    }

    /**
     * The "Threat Detected" lines for laravel.log, written when the rows are.
     *
     * @param  array<int, string>  $lines
     */
    private static function logLines(array $lines): void
    {
        foreach ($lines as $line) {
            self::logQuietly('warning', $line);
        }
    }

    /**
     * @param  array<int, array<string, mixed>>  $rows
     */
    private function hasHighSeverity(array $rows): bool
    {
        foreach ($rows as $row) {
            if (($row['threat_level'] ?? null) === 'high') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<int, array<string, mixed>>  $rows
     * @param  array<int, string>  $types
     * @param  array<string, mixed>|null  $alert
     */
    private function writeNow(string $ip, array $rows, array $types, ?array $alert): void
    {
        try {
            DB::table(config('threat-detection.table_name', 'threat_logs'))->insert(self::writableRows($rows));
        } catch (\Throwable $e) {
            $this->reportWriteFailure($e);
            throw $e;
        }

        $this->markTypesLogged($ip, $types);

        if ($alert !== null) {
            $this->sendNotifications($ip, (string) $alert['url'], (string) $alert['type'], (string) $alert['threat_level'], (string) $alert['user_agent']);
        }
    }

    /**
     * Add who was signed in to the rows a request has already written.
     *
     * A serious detection is written before the application runs, when nobody can
     * be known yet. Call this after the response. With the queue on, the rows may
     * still be waiting in it, so the name waits behind them.
     */
    public function nameUser(string $requestId, int|string $userId): void
    {
        if (config('threat-detection.queue.enabled', false)
            && $this->pushToQueue((new NameThreatLogUser($requestId, $userId))->delay(60))) {
            return;
        }

        self::writeUser($requestId, $userId);
    }

    /** The write itself, for nameUser() and its job. Without the request_id column there is no telling which rows. */
    public static function writeUser(string $requestId, int|string $userId): void
    {
        if (self::$ruleColumns ??= self::tableHasRuleColumns()) {
            DB::table(config('threat-detection.table_name', 'threat_logs'))
                ->where('request_id', $requestId)
                ->whereNull('user_id')
                ->update(['user_id' => $userId]);
        }
    }

    /**
     * The columns the rule engine added to the log table. A row carries them,
     * but a table that has not been migrated does not have them, and an INSERT
     * naming a column that is not there fails for the *whole* batch: every
     * detection would be discarded because the package was upgraded before the
     * migration was run. They are left out until they exist.
     */
    private const RULE_COLUMNS = ['rule_ids', 'anomaly_score', 'request_id'];

    private static ?bool $ruleColumns = null;

    /**
     * @param  array<int, array<string, mixed>>  $rows
     * @return array<int, array<string, mixed>>
     */
    public static function writableRows(array $rows): array
    {
        if (self::$ruleColumns ??= self::tableHasRuleColumns()) {
            return $rows;
        }

        return array_map(static fn (array $row): array => array_diff_key($row, array_flip(self::RULE_COLUMNS)), $rows);
    }

    private static function tableHasRuleColumns(): bool
    {
        try {
            return Schema::hasColumns((string) config('threat-detection.table_name', 'threat_logs'), self::RULE_COLUMNS);
        } catch (\Throwable) {
            return false;
        }
    }

    /** Forget which failures were already explained, so they can be explained again. */
    public static function flushCaches(): void
    {
        self::$ruleColumns = null;
        self::$queueFailureWarned = false;
        self::$writeFailureWarned = false;
        self::$cacheFailureWarned = false;
        self::flushLoggedOnce();
    }
}
