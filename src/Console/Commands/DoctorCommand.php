<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Alerts\AlertDispatcher;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Edge\EdgeSync;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Limits\LimitPolicy;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Console\Command;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Routing\Router;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Schema;

/**
 * Checks that threat detection is actually working, not merely installed.
 *
 * Every check here corresponds to a way this package has been observed to fail
 * silently on a real application: a table that predates a migration, a config
 * published two versions ago that shadows the pattern fixes shipped since, a
 * middleware that was never wired into a group. None of them raise an error a
 * user would notice — the dashboard just stays empty, which reads as "no
 * attacks" rather than "nothing is being recorded".
 */
class DoctorCommand extends Command
{
    protected $signature = 'threat-detection:doctor';

    protected $description = 'Check that threat detection is installed, wired up and recording';

    /** Columns the detection writer inserts. Missing any one discards every threat. */
    private const WRITE_COLUMNS = [
        'ip_address', 'url', 'user_agent', 'type', 'payload', 'threat_level',
        'confidence_score', 'confidence_label', 'user_id', 'created_at', 'updated_at',
    ];

    /** Columns the dashboard and API select. Missing any one breaks those, not detection. */
    private const READ_COLUMNS = [
        'is_false_positive', 'action_taken', 'country_code', 'country_name',
        'cloud_provider', 'is_cloud_ip', 'is_foreign',
    ];

    /**
     * @var array<int, array<int, string>>
     */
    private const RECOMMENDED_INDEXES = [
        ['created_at'],
        ['ip_address', 'created_at'],
        ['threat_level', 'created_at'],
    ];

    /** Days after which the shipped Cloudflare list is worth a second look. */
    private const CLOUDFLARE_LIST_MAX_AGE_DAYS = 180;

    private int $failures = 0;

    private int $warnings = 0;

    public function handle(): int
    {
        $this->newLine();
        $this->line('  <fg=white;options=bold>Threat Detection — health check</>');
        $this->newLine();

        $this->checkEnabled();
        $this->checkWriteSchema();
        $this->checkReadSchema();
        $this->checkExclusionTable();
        $this->checkIndexes();
        $this->checkRuleColumns();
        $this->checkExclusionScoping();
        $this->checkRules();
        $this->checkFirewall();
        $this->checkLimits();
        $this->checkMonitoring();
        $this->checkMiddleware();
        $this->checkConfigDrift();
        $this->checkOptInFeatures();
        $this->checkShadowedPatterns();
        $this->checkCacheDriver();
        $this->checkHttpClient();
        $this->checkDashboardExposure();
        $this->checkProxyTrust();
        $this->checkCloudflareList();
        $this->checkSkippedRoutes();
        $this->checkCsrfCoverage();
        $this->checkSessionCookie();
        $this->checkRetention();

        return $this->summarise();
    }

    // ── checks ──────────────────────────────────────────────────────────────

    private function checkEnabled(): void
    {
        if (!config('threat-detection.enabled', true)) {
            $this->reportFailure('Detection is disabled', 'Set THREAT_DETECTION_ENABLED=true in your .env.');

            return;
        }

        $envs = config('threat-detection.enabled_environments');
        $current = $this->laravel->environment();

        if (!empty($envs) && !in_array($current, $envs, true)) {
            $this->reportFailure(
                "Detection is off in this environment ('{$current}')",
                "Add '{$current}' to enabled_environments, or set it to null to run everywhere."
            );

            return;
        }

        $this->reportPass('Detection is enabled for this environment');
    }

    private function checkWriteSchema(): void
    {
        $table = config('threat-detection.table_name', 'threat_logs');

        if (!$this->tableExists($table)) {
            $this->reportFailure(
                "The '{$table}' table does not exist — nothing can be recorded",
                $this->migrateHint()
            );

            return;
        }

        $missing = $this->missingColumns($table, self::WRITE_COLUMNS);

        if ($missing !== []) {
            $this->reportFailure(
                "'{$table}' is missing " . implode(', ', $missing) . ' — EVERY threat is being discarded',
                $this->migrateHint()
            );

            return;
        }

        $this->reportPass("'{$table}' has every column the writer needs");
    }

    private function checkReadSchema(): void
    {
        $table = config('threat-detection.table_name', 'threat_logs');

        if (!$this->tableExists($table)) {
            return;
        }

        $missing = $this->missingColumns($table, self::READ_COLUMNS);

        if ($missing !== []) {
            $this->reportWarning(
                "'{$table}' is missing " . implode(', ', $missing) . ' — the dashboard and API will error',
                $this->migrateHint()
            );

            return;
        }

        $this->reportPass('Dashboard and API columns are present');
    }

    private function checkExclusionTable(): void
    {
        if (!$this->tableExists('threat_exclusion_rules')) {
            $this->reportWarning(
                "No 'threat_exclusion_rules' table — marking a threat as a false positive will fail",
                $this->migrateHint()
            );

            return;
        }

        $this->reportPass('False-positive exclusion rules table is present');
    }

    /**
     * The indexes the time-windowed queries need. Without them the dashboard,
     * the purge and the correlation reports slow down as the table grows, which
     * is during an attack.
     */
    private function checkIndexes(): void
    {
        $table = config('threat-detection.table_name', 'threat_logs');

        if (!$this->tableExists($table)) {
            return;
        }

        try {
            $missing = [];

            foreach (self::RECOMMENDED_INDEXES as $columns) {
                if (!Schema::hasIndex($table, $columns)) {
                    $missing[] = implode(' + ', $columns);
                }
            }
        } catch (\Throwable) {
            return;
        }

        if ($missing !== []) {
            $this->reportWarning(
                "'{$table}' has no index on " . implode(', ', $missing) . ' — time-windowed queries will slow down as the table grows',
                $this->migrateHint()
            );

            return;
        }

        $this->reportPass("'{$table}' has its time-window indexes");
    }

    /**
     * The columns that say which rule fired and what the request scored. The
     * package works without them (it leaves them out of what it writes), so
     * this is a warning: detections are being recorded, with less in them.
     */
    private function checkRuleColumns(): void
    {
        $table = config('threat-detection.table_name', 'threat_logs');

        if (!$this->tableExists($table)) {
            return;
        }

        $missing = $this->missingColumns($table, ['rule_ids', 'anomaly_score', 'request_id']);

        if ($missing !== []) {
            $this->reportWarning(
                "'{$table}' has no " . implode(', ', $missing) . ' column — detections are recorded without the rule ids, anomaly score or request id',
                $this->migrateHint()
            );

            return;
        }

        $this->reportPass('Detections record their rule ids, anomaly score and request id');
    }

    private function checkExclusionScoping(): void
    {
        if (!$this->tableExists('threat_exclusion_rules')) {
            return;
        }

        $missing = $this->missingColumns('threat_exclusion_rules', ['rule_id', 'route_name', 'expires_at']);

        if ($missing !== [] || !$this->tableExists('threat_exclusion_audit')) {
            $this->reportWarning(
                'Exclusions cannot be scoped by rule, route or expiry, or audited — ' . ($missing !== [] ? 'threat_exclusion_rules is missing ' . implode(', ', $missing) : 'threat_exclusion_audit does not exist'),
                $this->migrateHint()
            );

            return;
        }

        $this->reportPass('Exclusions can be scoped by rule, route and expiry, and are audited');
    }

    /**
     * Every rule that was defined and did not load, or loaded switched off.
     * A rule file with a typo should not be a silent gap.
     */
    private function checkRules(): void
    {
        try {
            $rules = (new PatternCatalogue)->rules();
        } catch (\Throwable $e) {
            $this->reportFailure('The rules could not be loaded: ' . $e->getMessage(), 'Fix the rule file or custom_patterns entry named in the log.');

            return;
        }

        $all = $rules->all();
        $off = count(array_filter($all, static fn ($rule): bool => !$rule->enabled));

        $this->reportPass(count($all) . ' rules loaded' . ($off > 0 ? ", {$off} switched off or above paranoia_level" : ''));

        // Only an application rule can be broken: the shipped ones are fixed.
        $paths = (array) config('threat-detection.rules.paths', []);

        foreach ($paths as $path) {
            if (!is_string($path) || !is_dir($path)) {
                $this->reportWarning('rules.paths names a directory that does not exist: ' . (is_string($path) ? $path : gettype($path)), 'Create it, or remove it from rules.paths.');
            }
        }
    }

    /**
     * The firewall's mode, and the things enforcing depends on. In monitor mode
     * (the default) nothing here can hurt anyone and it is only reported; in
     * enforce mode each of these is a way for the firewall to refuse the wrong
     * people or to refuse nobody.
     */
    private function checkFirewall(): void
    {
        $state = new EnforcementState;
        $mode = $state->configured();
        $configured = strtolower(trim((string) config('threat-detection.firewall.mode', 'monitor')));

        if ($configured !== $mode) {
            $this->reportWarning("firewall.mode is '{$configured}', which is not off, monitor or enforce, so monitor is in use", 'Set THREAT_DETECTION_FIREWALL to off, monitor or enforce.');
        }

        if ($mode === 'off') {
            $this->reportWarning('The firewall is off: nothing is detected', 'Set THREAT_DETECTION_FIREWALL=monitor to record attacks without refusing anything.');

            return;
        }

        $global = $this->globalMiddleware();
        $firewall = (bool) array_intersect($global, [FirewallMiddleware::class, 'threat-detection.firewall']);
        $passive = (bool) array_intersect($global, [ThreatDetectionMiddleware::class, 'threat-detect']);

        if ($mode === 'monitor') {
            $this->reportPass('Firewall is in monitor mode: attacks are recorded and none is refused. When it is safe to refuse them: php artisan threat-detection:ready');

            return;
        }

        if (!$firewall) {
            $this->reportFailure(
                'firewall.mode is enforce but FirewallMiddleware is not registered, so NOTHING IS BEING REFUSED',
                'Replace ThreatDetectionMiddleware with \\Dhanush167\\ThreatDetection\\Http\\Middleware\\FirewallMiddleware::class in bootstrap/app.php (append, not prepend).'
            );

            return;
        }

        if ($passive) {
            $this->reportWarning('Both FirewallMiddleware and ThreatDetectionMiddleware are registered globally', 'Remove ThreatDetectionMiddleware: the firewall does everything it does.');
        }

        // Prepended, it runs before TrustProxies has said which proxies to believe,
        // so behind a load balancer every visitor has the balancer's address.
        $position = array_search(FirewallMiddleware::class, $global, true);
        $trust = array_filter($global, static fn ($m): bool => is_string($m) && is_a($m, TrustProxies::class, true));

        if ($position !== false && $trust !== [] && $position < min(array_keys($trust))) {
            $this->reportWarning(
                'FirewallMiddleware runs before TrustProxies, so the client address is read before proxies are trusted',
                'Register it with $middleware->append(...), not prepend(...), in bootstrap/app.php.'
            );
        }

        if ($state->isPaused()) {
            $this->reportWarning('Enforcement is PAUSED: requests are detected and recorded but none is refused', 'Resume with: php artisan threat-detection:enforcement resume');
        }

        if ($this->trustsEveryProxy()) {
            $this->reportWarning(
                'Enforcing while TrustProxies is * : a client can name its own address, so it can evade a ban or have someone else banned',
                'List your proxy addresses in TrustProxies (or the Cloudflare ranges), and keep the origin closed to everything else.'
            );
        }

        if (CounterStoreFactory::resolveForEvents() === null) {
            $this->reportWarning('No counter backend, so addresses that keep attacking are never banned automatically (requests are still refused by score)', 'Use Redis or Memcached, or enable APCu. See THREAT_DETECTION_COUNTER_DRIVER.');
        }

        if (!$this->tableExists('threat_bans')) {
            $this->reportWarning('There is no threat_bans table, so bans cannot be remembered between requests', $this->migrateHint());
        }

        $this->reportPass('Firewall is enforcing: requests that reach the threshold are refused');
    }

    /**
     * Rate limits, login protection and scanner detection: what each is set to,
     * and the ways each can quietly protect nothing. The commonest is a login URL
     * that is not the one it was told about.
     */
    private function checkLimits(): void
    {
        if ((new EnforcementState)->configured() === 'off') {
            return;
        }

        $problems = [];
        $policies = LimitPolicy::fromConfig(config('threat-detection.limits.policies', []), $problems);

        if ($problems !== []) {
            $this->reportWarning('limits.policies has entries that are skipped: ' . implode('; ', $problems), 'Fix them in config/threat-detection.php. A policy that is skipped limits nothing.');
        }

        $auth = filter_var(config('threat-detection.limits.auth.enabled', true), FILTER_VALIDATE_BOOLEAN);
        $scanners = filter_var(config('threat-detection.limits.scanners.enabled', true), FILTER_VALIDATE_BOOLEAN);

        if (CounterStoreFactory::resolveForEvents() === null && ($policies !== [] || $auth || $scanners)) {
            $this->reportWarning(
                'No counter backend, so rate limits, login protection and scanner detection count nothing',
                'Use Redis or Memcached, or enable APCu. See THREAT_DETECTION_COUNTER_DRIVER.'
            );
        }

        if ($auth) {
            $unmatched = $this->loginPathsWithoutARoute();

            if ($unmatched !== []) {
                $this->reportWarning(
                    'Login protection watches ' . implode(', ', $unmatched) . ' but no POST route matches, so it may protect nothing',
                    'Set limits.auth.paths to your real login URL (for example "login", "api/login" or "auth/*").'
                );
            }
        }

        $this->reportPass(
            count($policies) . ' rate-limit polic' . (count($policies) === 1 ? 'y' : 'ies')
            . ', login protection ' . ($auth ? 'on' : 'off')
            . ', scanner detection ' . ($scanners ? 'on' : 'off')
        );
    }

    /**
     * Statistics, alerts, the Cloudflare sync and the metrics endpoint: the
     * parts that need something outside the request (the scheduler, a channel,
     * a token) and so fail quietly when it is missing.
     */
    private function checkMonitoring(): void
    {
        if ((new EnforcementState)->configured() === 'off') {
            return;
        }

        $this->checkStatistics();
        $this->checkAlerts();
        $this->checkEdgeSync();
        $this->checkMetrics();
    }

    private function checkStatistics(): void
    {
        // Only the firewall middleware counts traffic.
        if (!array_intersect($this->globalMiddleware(), [FirewallMiddleware::class, 'threat-detection.firewall'])) {
            return;
        }

        if (!filter_var(config('threat-detection.stats.enabled', true), FILTER_VALIDATE_BOOLEAN)) {
            $this->reportPass('Traffic statistics are off, so the dashboard shows no traffic charts');

            return;
        }

        if (CounterStoreFactory::resolve() === null) {
            $this->reportWarning('No counter backend, so traffic is not counted and the dashboard charts stay empty', 'Use Redis or Memcached, or enable APCu. See THREAT_DETECTION_COUNTER_DRIVER.');

            return;
        }

        if (!$this->tableExists('threat_stats_minute')) {
            $this->reportWarning('There is no threat_stats_minute table, so traffic statistics are counted but never saved', $this->migrateHint());

            return;
        }

        $rolled = app(TrafficReport::class)->lastRolledAt();

        if ($rolled === null) {
            $this->reportWarning(
                'Traffic statistics have never been rolled up: the scheduler is not running threat-detection:rollup',
                'Run the scheduler every minute: * * * * * cd /path/to/app && php artisan schedule:run >> /dev/null 2>&1'
            );

            return;
        }

        if ($rolled->lt(now()->subMinutes(5))) {
            $this->reportWarning(
                'Traffic statistics were last rolled up ' . $rolled->diffForHumans() . ': the scheduler has stopped, or has stopped running this task',
                'Check that schedule:run is called every minute, then run: php artisan threat-detection:rollup'
            );

            return;
        }

        $this->reportPass('Traffic statistics are being written (last rollup ' . $rolled->diffForHumans() . ')');
    }

    private function checkAlerts(): void
    {
        $dispatcher = app(AlertDispatcher::class);
        $channels = $dispatcher->configuredChannels();

        $url = (string) config('threat-detection.alerts.webhook.url', '');

        if ($url !== '') {
            if (!str_starts_with(strtolower($url), 'https://')) {
                $this->reportWarning('The alert webhook is not https://, so alerts travel in the clear', 'Use an https:// URL.');
            }

            if ((string) config('threat-detection.alerts.webhook.secret', '') === '') {
                $this->reportWarning('The alert webhook has no secret, so its receiver cannot tell our alerts from a forged one', 'Set THREAT_DETECTION_ALERT_WEBHOOK_SECRET and verify the X-Threat-Detection-Signature header.');
            }
        }

        if (filter_var(config('threat-detection.alerts.digest.enabled', false), FILTER_VALIDATE_BOOLEAN) && $channels === []) {
            $this->reportWarning('The digest is on but no alert channel is configured, so it is sent nowhere', 'Set a Slack webhook (with notifications enabled), THREAT_DETECTION_ALERT_WEBHOOK or THREAT_DETECTION_ALERT_MAIL.');
        }

        if ($channels === []) {
            if ((new EnforcementState)->configured() === 'enforce') {
                $this->reportWarning('No alert channel is set up, so nobody is told when an address is banned or a login is attacked', 'Set THREAT_DETECTION_ALERT_WEBHOOK, THREAT_DETECTION_ALERT_MAIL or the Slack webhook.');
            }

            return;
        }

        $this->reportPass('Alerts go to: ' . implode(', ', $channels));
    }

    private function checkEdgeSync(): void
    {
        $sync = app(EdgeSync::class);

        if (!$sync->enabled()) {
            return;
        }

        if (!$sync->configured()) {
            $this->reportWarning('Cloudflare sync is on but the token, account id or list id is missing, so nothing is synced', 'Set THREAT_DETECTION_CLOUDFLARE_TOKEN, THREAT_DETECTION_CLOUDFLARE_ACCOUNT and THREAT_DETECTION_CLOUDFLARE_LIST.');

            return;
        }

        $last = $sync->last();

        if ($last === null) {
            $this->reportWarning('Cloudflare sync has not run yet', 'Run it once by hand: php artisan threat-detection:edge-sync --dry-run, and check the scheduler.');

            return;
        }

        if (!$last['ok']) {
            $this->reportWarning('The last Cloudflare sync failed: ' . $last['message'], 'Run: php artisan threat-detection:edge-sync --dry-run');

            return;
        }

        if ($last['at'] < now()->subMinutes(30)->getTimestamp()) {
            $this->reportWarning('The last Cloudflare sync was ' . Carbon::createFromTimestamp($last['at'])->diffForHumans(), 'It should run every five minutes. Check the scheduler.');

            return;
        }

        $this->reportPass('Cloudflare list is in sync (' . $last['message'] . ', ' . Carbon::createFromTimestamp($last['at'])->diffForHumans() . ')');
    }

    private function checkMetrics(): void
    {
        if (!filter_var(config('threat-detection.metrics.enabled', false), FILTER_VALIDATE_BOOLEAN)) {
            return;
        }

        $token = (string) config('threat-detection.metrics.token', '');

        if ($token === '') {
            $this->reportWarning('Metrics are enabled but there is no token, so the endpoint answers nobody', 'Set THREAT_DETECTION_METRICS_TOKEN to a long random string (php artisan tinker --execute="echo bin2hex(random_bytes(32));").');

            return;
        }

        if (strlen($token) < 32) {
            $this->reportWarning('The metrics token is shorter than 32 characters, and the endpoint is reachable from the internet', 'Use at least 32 random characters, and set metrics.allowed_ips to your monitoring server.');

            return;
        }

        $this->reportPass('Metrics are served behind a token');
    }

    /**
     * The configured login paths that no POST route answers.
     *
     * @return array<int, string>
     */
    private function loginPathsWithoutARoute(): array
    {
        try {
            $routes = $this->laravel->make('router')->getRoutes()->getRoutes();
        } catch (\Throwable) {
            return [];
        }

        $unmatched = [];

        foreach ((array) config('threat-detection.limits.auth.paths', ['login']) as $pattern) {
            if (!is_string($pattern) || $pattern === '') {
                continue;
            }

            $matched = false;

            foreach ($routes as $route) {
                if (in_array('POST', $route->methods(), true) && fnmatch(ltrim($pattern, '/'), ltrim($route->uri(), '/'))) {
                    $matched = true;

                    break;
                }
            }

            if (!$matched) {
                $unmatched[] = $pattern;
            }
        }

        return $unmatched;
    }

    private function checkMiddleware(): void
    {
        if (!$this->middlewareIsActive()) {
            $this->reportFailure(
                'The detection middleware is not applied to any route — no request is being scanned',
                'Register \\Dhanush167\\ThreatDetection\\Http\\Middleware\\ThreatDetectionMiddleware::class globally with '
                . '$middleware->append(...) in bootstrap/app.php, or apply the \'threat-detect\' alias to specific routes.'
            );

            return;
        }

        /*
         * Group and route middleware only runs once the router has matched a
         * route. A request for a path nothing serves — /wp-admin, /.env — is a
         * 404 raised before either is gathered, so those probes are never seen.
         * A fallback route answers every path and brings them back into reach.
         */
        if (!$this->middlewareIsGlobal() && !$this->hasFallbackRoute()) {
            $this->reportWarning(
                'The detection middleware is not global, so probes for paths no route serves are not recorded',
                'Register it with $middleware->append(...) in bootstrap/app.php to see them. '
                . 'The trade-off: it then runs before the session starts, so rows carry no signed-in user.'
            );

            return;
        }

        $this->reportPass('Detection middleware is wired up');
    }

    private function middlewareIsGlobal(): bool
    {
        $needles = [ThreatDetectionMiddleware::class, FirewallMiddleware::class, 'threat-detect', 'threat-detection.firewall'];

        foreach ($this->globalMiddleware() as $middleware) {
            if (in_array($middleware, $needles, true)) {
                return true;
            }
        }

        return false;
    }

    private function hasFallbackRoute(): bool
    {
        try {
            foreach ($this->laravel->make('router')->getRoutes()->getRoutes() as $route) {
                if ($route->isFallback) {
                    return true;
                }
            }
        } catch (\Throwable) {
            // Nothing to learn from a route table that cannot be read.
        }

        return false;
    }

    /**
     * mergeConfigFrom merges top-level keys only, and a published file wins
     * outright for every key it defines. A config published before a feature
     * existed silently keeps the old behaviour for that key.
     */
    private function checkConfigDrift(): void
    {
        $published = config_path('threat-detection.php');

        if (!file_exists($published)) {
            $this->reportPass('Using package config defaults (nothing published)');

            return;
        }

        $theirs = @include $published;
        $ours = @include __DIR__ . '/../../../config/threat-detection.php';

        if (!is_array($theirs) || !is_array($ours)) {
            $this->reportWarning('Could not read the published config for comparison', 'Check ' . $published . ' returns an array.');

            return;
        }

        $missing = $this->missingOptions($ours, $theirs);
        $obsolete = array_diff(array_keys($theirs), array_keys($ours));

        if ($missing === [] && $obsolete === []) {
            $this->reportPass('Published config matches this version');

            return;
        }

        if ($missing !== []) {
            $this->reportWarning(
                'Published config predates ' . count($missing) . ' option(s): ' . implode(', ', $missing),
                'Those run on package defaults. Re-publish with --force after backing up, or hand-merge.'
            );
        }

        if ($obsolete !== []) {
            $this->reportWarning(
                'Published config defines ' . count($obsolete) . ' option(s) this version ignores: ' . implode(', ', $obsolete),
                'Harmless, but a sign the file is old — see the note above.'
            );
        }
    }

    /**
     * Options this version defines that the published file lacks, at any
     * depth.
     *
     * Top-level keys alone missed the case that matters most: an option added
     * *inside* a block the published file already has. That is how
     * probe_tracking.ai_infrastructure went missing on every install with a
     * published config — and this check, comparing top-level keys, reported
     * the file as current.
     *
     * Recurses only into blocks of named options. A map of data — probe
     * paths, patterns, labels — is the operator's content, and a missing
     * entry there is a choice, not drift.
     *
     * @param  array<mixed>  $ours
     * @param  array<mixed>  $theirs
     * @return array<int, string>
     */
    private function missingOptions(array $ours, array $theirs, string $prefix = ''): array
    {
        $missing = [];

        foreach ($ours as $key => $value) {
            $path = $prefix === '' ? (string) $key : "{$prefix}.{$key}";

            if (!array_key_exists($key, $theirs)) {
                $missing[] = $path;

                continue;
            }

            if (is_array($value) && is_array($theirs[$key]) && $this->isOptionBlock($value)) {
                array_push($missing, ...$this->missingOptions($value, $theirs[$key], $path));
            }
        }

        return $missing;
    }

    /** @param  array<mixed>  $block */
    private function isOptionBlock(array $block): bool
    {
        if ($block === [] || array_is_list($block)) {
            return false;
        }

        foreach (array_keys($block) as $key) {
            if (!is_string($key) || !preg_match('/^[a-z][a-z0-9_]*$/', $key)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The opt-in features, checked only when switched on. Each can be on and
     * still do nothing — a missing table, a missing dependency — and none of
     * them fails loudly on its own, by design, because they must never cost
     * the application anything.
     */
    private function checkOptInFeatures(): void
    {
        if (config('threat-detection.actor_signals.enabled', false)) {
            $table = (string) config('threat-detection.actor_signals.table', 'threat_actor_signals');

            $this->tableExists($table)
                ? $this->reportPass("Actor signals are recorded to '{$table}'")
                : $this->reportFailure("Actor signals are on but the '{$table}' table does not exist — nothing is recorded", $this->migrateHint());
        }

        if (config('threat-detection.actor_score.enabled', false) && !config('threat-detection.actor_signals.enabled', false)) {
            $this->reportWarning(
                'Actor scoring is on without actor signals — the mutation and cadence terms stay at zero',
                'Set THREAT_DETECTION_ACTOR_SIGNALS=true and run the package migrations.'
            );
        }

        if (config('threat-detection.probe_tracking.ai_infrastructure.enabled', false)) {
            config('threat-detection.probe_tracking.enabled', true)
                ? $this->reportPass('AI-infrastructure probe pack is on')
                : $this->reportWarning(
                    'The AI-infrastructure probe pack is on but probe tracking is off, so it never runs',
                    'Set THREAT_DETECTION_PROBE_TRACKING=true, or turn the pack off.'
                );
        }
    }

    /**
     * The specific, dangerous form of config drift: a published custom pattern
     * whose label matches a built-in one. The published copy wins, so pattern
     * fixes shipped since publication never take effect. This is how the
     * v1.3.1 "Chrome/120.0.0.0 logged as SSRF" false positive came back on a
     * live app long after it was fixed.
     */
    private function checkShadowedPatterns(): void
    {
        $service = $this->laravel->make(ThreatDetectionService::class);

        $builtIn = array_flip($service->getDefaultThreatPatterns());
        $shadowed = [];

        foreach ((array) config('threat-detection.custom_patterns', []) as $regex => $entry) {
            $label = is_array($entry) ? ($entry['label'] ?? null) : $entry;

            if (is_string($label) && isset($builtIn[$label]) && $regex !== $builtIn[$label]) {
                $shadowed[] = $label;
            }
        }

        if ($shadowed === []) {
            $this->reportPass('No custom pattern shadows a built-in one');

            return;
        }

        $this->reportWarning(
            count($shadowed) . ' custom pattern(s) shadow a built-in: ' . implode(', ', array_unique($shadowed)),
            'Your copy runs instead of the maintained one, so later fixes to it never reach you. '
            . 'Delete these from custom_patterns unless you meant to override them.'
        );
    }

    /**
     * Laravel's HTTP client wraps Guzzle, which is a suggest rather than a
     * requirement — detection makes no outbound request. Without it the geo
     * lookup and the Slack webhook fallback both fail inside best-effort
     * catches, so enrichment quietly does nothing and alerts quietly go
     * nowhere.
     */
    private function checkHttpClient(): void
    {
        if (!class_exists('GuzzleHttp\Client')) {
            $this->reportWarning(
                'No HTTP client — geo enrichment and Slack webhook alerts will do nothing',
                'Run: composer require guzzlehttp/guzzle. Detection itself is unaffected.'
            );

            return;
        }

        $this->reportPass('HTTP client available for enrichment and alerts');
    }

    private function checkCacheDriver(): void
    {
        $store = CounterStoreFactory::resolve();

        if ($store === null) {
            $events = CounterStoreFactory::resolveForEvents();

            $this->reportWarning(
                'DDoS detection is off — ' . CounterStoreFactory::unavailableReason(),
                'Use redis or memcached as the cache store, or enable the APCu extension on a single server. Pattern detection is unaffected.'
                . ($events !== null ? " Bans, login protection and rate limits do work: they are counted in {$events->name()}." : '')
            );

            return;
        }

        $this->reportPass("Flood counting uses {$store->name()}");
    }

    /**
     * Who can open the dashboard and call the API is decided by two Gates. If
     * either surface is on and the application never defined them, the package's
     * defaults are in force: local only, which in production means nobody. That
     * is safe, and also the reason the dashboard is empty for the operator, so
     * it is said plainly rather than left to be discovered as a 403.
     */
    private function checkDashboardExposure(): void
    {
        $dashboard = (bool) config('threat-detection.dashboard.enabled', false);
        $api = (bool) config('threat-detection.api.enabled', false);

        if (!$dashboard && !$api) {
            $this->reportPass('Dashboard and API are off, so nothing is exposed');

            return;
        }

        $surfaces = implode(' and ', array_filter([$dashboard ? 'dashboard' : null, $api ? 'API' : null]));
        $defaulted = $this->gatesLeftAtTheDefault();

        if ($defaulted === []) {
            $this->reportPass("Access to the {$surfaces} is decided by your own gates");
        } else {
            $this->reportWarning(
                'Gate(s) not defined: ' . implode(', ', $defaulted) . ". Access to the {$surfaces} is limited to the local environment",
                "That is safe, but nobody can open it in production. Define them, e.g. in a service provider's boot(): "
                . "Gate::define('" . AuthorizeThreatDetection::VIEW . "', fn (?User \$user) => \$user?->is_admin);"
            );
        }

        // The API sits in the stateless `api` group, which has no session: a
        // gate that asks "who is this?" sees a guest unless something
        // authenticates the request first.
        $apiMiddleware = (array) config('threat-detection.api.middleware', []);

        if ($api && !in_array('web', $apiMiddleware, true) && !$this->hasAuthMiddleware($apiMiddleware)) {
            $this->reportWarning(
                'The API is on but api.middleware has nothing that identifies the caller',
                "Add e.g. 'auth:sanctum' to threat-detection.api.middleware, or your gate will only ever see a guest."
            );
        }
    }

    /**
     * The gates still holding the callback this package registered, i.e. the
     * ones the application never defined.
     *
     * @return array<int, string>
     */
    private function gatesLeftAtTheDefault(): array
    {
        $registered = $this->laravel->bound('threat-detection.default-gates')
            ? (array) $this->laravel->make('threat-detection.default-gates')
            : [];

        $current = Gate::abilities();

        return array_values(array_filter(
            array_keys($registered),
            fn (string $ability) => ($current[$ability] ?? null) === $registered[$ability]
        ));
    }

    /** @param  array<int, mixed>  $middleware */
    private function hasAuthMiddleware(array $middleware): bool
    {
        foreach ($middleware as $entry) {
            if (is_string($entry) && str_starts_with($entry, 'auth')) {
                return true;
            }
        }

        return false;
    }

    /**
     * The whitelist keys off $request->ip(), which honours X-Forwarded-For from
     * any proxy the app trusts. TrustProxies at '*' trusts whoever connects
     * directly, so if the app can be reached without passing through the proxy,
     * a client names its own address, and a whitelisted one is never scanned.
     *
     * Only reported when a whitelist exists to subvert. Whether the origin is
     * reachable around the proxy is not something this command can see, so this
     * is a warning, never a failure.
     */
    private function checkProxyTrust(): void
    {
        if (empty(config('threat-detection.whitelisted_ips', [])) || !$this->trustsEveryProxy()) {
            return;
        }

        $this->reportWarning(
            'The IP whitelist trusts X-Forwarded-For from any client (TrustProxies is *)',
            'Make sure the app is reachable only through your proxy, or list the proxy addresses in TrustProxies.'
        );
    }

    /**
     * Whether TrustProxies is set to trust any caller.
     *
     * Read the way the framework reads it: from each TrustProxies middleware
     * in the kernel's global stack, which covers bootstrap/app.php (applied
     * when the kernel is built) and an app subclass alike, then
     * config('trustedproxy.proxies'). Anything that
     * cannot be read is treated as not a wildcard: this check may miss a
     * case, never invent one.
     */
    private function trustsEveryProxy(): bool
    {
        $candidates = [config('trustedproxy.proxies')];

        try {
            foreach ($this->globalMiddleware() as $middleware) {
                if (is_string($middleware) && is_a($middleware, TrustProxies::class, true)) {
                    $candidates[] = (new \ReflectionMethod($middleware, 'proxies'))
                        ->invoke($this->laravel->make($middleware));
                }
            }
        } catch (\Throwable) {
            // Unreadable: fall through with what was collected.
        }

        foreach ($candidates as $proxies) {
            foreach ((array) $proxies as $proxy) {
                if ($proxy === '*' || $proxy === '**') {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The shipped Cloudflare list is data with a date. A range Cloudflare
     * added after it is treated as an ordinary visitor, so every client behind
     * that edge would look like one address.
     */
    private function checkCloudflareList(): void
    {
        $resolver = new ClientIpResolver;

        if (!$resolver->cloudflareEnabled()) {
            // With the sync on, the site is behind Cloudflare by its own account.
            app(EdgeSync::class)->enabled()
                ? $this->reportWarning('Cloudflare sync is on but THREAT_DETECTION_CLOUDFLARE is not, so every visitor looks like a Cloudflare address and none of them can be banned', 'Set THREAT_DETECTION_CLOUDFLARE=true.')
                : $this->reportPass('CF-Connecting-IP is not used (behind Cloudflare, set THREAT_DETECTION_CLOUDFLARE=true)');

            return;
        }

        if (!$resolver->hasZoneSecret()) {
            $this->reportWarning(
                'CF-Connecting-IP is believed from any Cloudflare address, and a Cloudflare Worker in someone else\'s account can send a false one',
                'Set THREAT_DETECTION_CLOUDFLARE_SECRET and add the matching header with a Transform Rule (docs/cloudflare-apache.md). Ignore this if your origin accepts only Cloudflare Tunnel or your own Authenticated Origin Pulls certificate.'
            );
        }

        $date = $resolver->bundledListDate();

        if ($date === null) {
            $this->reportPass('Cloudflare ranges come from your own configuration');

            return;
        }

        try {
            $age = (int) Carbon::parse($date)->diffInDays(now(), true);
        } catch (\Throwable) {
            return;
        }

        if ($age > self::CLOUDFLARE_LIST_MAX_AGE_DAYS) {
            $this->reportWarning(
                "The bundled Cloudflare IP list is {$age} days old ({$date})",
                'Update the package, or set threat-detection.proxy.cloudflare.ranges from https://www.cloudflare.com/ips/. Ignore this if you are not behind Cloudflare.'
            );

            return;
        }

        $this->reportPass("Cloudflare IP list is current ({$date})");
    }

    /**
     * skip_paths is for what takes no input. A route that accepts a POST under one
     * of its patterns is a part of the application where no attack is ever seen.
     * The usual one is `livewire/*`, which was in the shipped list and is still in
     * a configuration published before it was taken out.
     */
    private function checkSkippedRoutes(): void
    {
        // Tools for developers, behind their own authorization.
        $tools = ['telescope/*', 'horizon/*', '_debugbar/*'];
        $patterns = array_filter((array) config('threat-detection.skip_paths', []), static fn ($pattern): bool => is_string($pattern) && $pattern !== '' && !in_array($pattern, $tools, true));

        try {
            $routes = $this->laravel->make('router')->getRoutes()->getRoutes();
        } catch (\Throwable) {
            return;
        }

        $skipped = [];

        foreach ($routes as $route) {
            $uri = ltrim($route->uri(), '/');

            foreach (in_array('POST', $route->methods(), true) ? $patterns : [] as $pattern) {
                if (fnmatch($pattern, $uri)) {
                    $skipped[] = "/{$uri} ({$pattern})";

                    break;
                }
            }
        }

        if ($skipped !== []) {
            $this->reportWarning(
                'skip_paths covers routes that accept a POST, so nothing sent to them is scanned: ' . implode(', ', array_slice($skipped, 0, 5)) . (count($skipped) > 5 ? ' and ' . (count($skipped) - 5) . ' more' : ''),
                'Take the pattern out of skip_paths in config/threat-detection.php. To quiet one field instead, use safe_fields or safe_paths.'
            );
        }
    }

    /**
     * Laravel's own CSRF protection, checked rather than reimplemented.
     *
     * Reports session-based routes that change state without the framework's
     * CSRF middleware, and exclusions broad enough to switch it off. Stateless
     * routes (no session, so no ambient credential for a forged request to
     * ride) are not CSRF targets and are left out.
     */
    private function checkCsrfCoverage(): void
    {
        try {
            /** @var Router $router */
            $router = $this->laravel->make('router');
            $unprotected = [];
            $csrfClasses = [];

            // Laravel 12 ships VerifyCsrfToken (ValidateCsrfToken extends it).
            // Laravel 13 moved the implementation to PreventRequestForgery and
            // kept both old names as deprecated subclasses. Named as a string
            // because the class does not exist on 12; only those present in the
            // installed framework are kept.
            foreach ([ValidateCsrfToken::class, VerifyCsrfToken::class, 'Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery'] as $candidate) {
                if (class_exists($candidate)) {
                    $csrfClasses[] = $candidate;
                }
            }

            foreach ($router->getRoutes()->getRoutes() as $route) {
                $methods = array_diff($route->methods(), ['GET', 'HEAD', 'OPTIONS']);

                if ($methods === [] || str_starts_with(ltrim($route->uri(), '/'), '_')) {
                    continue;
                }

                $names = array_map(
                    static fn ($m): string => is_string($m) ? explode(':', $m)[0] : '',
                    $router->gatherRouteMiddleware($route)
                );

                $hasSession = (bool) array_filter($names, static fn (string $m): bool => is_a($m, StartSession::class, true));

                if (!$hasSession) {
                    continue;
                }

                $covered = (bool) array_filter(
                    $names,
                    static fn (string $m): bool => (bool) array_filter($csrfClasses, static fn (string $c): bool => is_a($m, $c, true))
                );

                if (!$covered) {
                    $unprotected[] = implode('|', $methods) . ' /' . ltrim($route->uri(), '/');
                }
            }

            $broad = $this->broadCsrfExclusions($csrfClasses);
        } catch (\Throwable) {
            return;
        }

        if ($unprotected !== []) {
            $this->reportWarning(
                count($unprotected) . ' session-based route(s) change state without CSRF protection: '
                    . implode(', ', array_slice($unprotected, 0, 5)) . (count($unprotected) > 5 ? ', …' : ''),
                'Put them in the web group, or add the CSRF middleware. Routes that use token authentication and no session do not need it.'
            );
        }

        if ($broad !== []) {
            $this->reportWarning(
                'CSRF verification is switched off for ' . implode(', ', $broad),
                'Narrow the validateCsrfTokens(except: …) list in bootstrap/app.php to the specific webhook paths that need it.'
            );
        }

        if ($unprotected === [] && $broad === []) {
            $this->reportPass("Laravel's CSRF protection covers every session-based route that changes state");
        }
    }

    /**
     * Exclusions that cover everything (or nearly), read from the framework's
     * own lists.
     *
     * Read by reflection, not from an instance: building the middleware needs
     * the application's encrypter, which throws when no APP_KEY is set, and a
     * check that silently skips itself is worse than none. The framework keeps
     * the list in the protected static $neverVerify (what
     * validateCsrfTokens(except: …) fills) and in the instance's own $except.
     *
     * @param  array<int, string>  $csrfClasses  class names confirmed by class_exists
     * @return array<int, string>
     */
    private function broadCsrfExclusions(array $csrfClasses): array
    {
        $paths = [];

        foreach ($csrfClasses as $class) {
            if (!class_exists($class)) {
                continue;
            }

            try {
                $reflection = new \ReflectionClass($class);

                if ($reflection->hasProperty('neverVerify')) {
                    $paths = array_merge($paths, (array) $reflection->getProperty('neverVerify')->getValue());
                }

                $paths = array_merge($paths, (array) ($reflection->getDefaultProperties()['except'] ?? []));
            } catch (\Throwable) {
                continue;
            }
        }

        return array_values(array_unique(array_filter(
            array_map('strval', $paths),
            static fn (string $path): bool => in_array(trim($path), ['*', '/*', '**', '/', ''], true)
        )));
    }

    /**
     * The session cookie is what a CSRF or session-theft attack goes after.
     * Reported in production only: a development site is on plain http.
     */
    private function checkSessionCookie(): void
    {
        if (!$this->laravel->environment('production') || config('session.driver') === 'array') {
            return;
        }

        $problems = [];

        if (config('session.secure') !== true) {
            $problems[] = 'secure is not true (the cookie is sent over http)';
        }

        if (config('session.http_only') === false) {
            $problems[] = 'http_only is false (scripts can read it)';
        }

        $sameSite = config('session.same_site');

        if ($sameSite === null || $sameSite === 'none') {
            $problems[] = "same_site is '" . ($sameSite ?? 'null') . "' (sent on cross-site requests)";
        }

        if ($problems !== []) {
            $this->reportWarning(
                'Session cookie: ' . implode('; ', $problems),
                'Set SESSION_SECURE_COOKIE=true and SESSION_SAME_SITE=lax (or strict) in your .env.'
            );

            return;
        }

        $this->reportPass('Session cookie is secure, http-only and same-site');
    }

    /**
     * Retention is off by default, so threat_logs keeps every IP address, URL
     * and user agent indefinitely. In the EU those are personal data, and
     * storage has to be limited (GDPR Art. 5(1)(e)). Reported in production
     * only: a development database may keep what it likes.
     */
    private function checkRetention(): void
    {
        if (config('threat-detection.retention.enabled', false) && ThreatDetectionServiceProvider::retentionDays() === null) {
            $this->reportFailure(
                'Retention is on but its period is not a number of days: '
                . var_export(config('threat-detection.retention.days'), true) . ' — nothing is being purged',
                'Set THREAT_DETECTION_RETENTION_DAYS to a whole number of days, 1 or more.'
            );

            return;
        }
        if (!$this->laravel->environment('production') || config('threat-detection.retention.enabled', false)) {
            return;
        }

        $this->reportWarning(
            'Retention is off: threat_logs keeps IP addresses, URLs and user agents indefinitely',
            'Set THREAT_DETECTION_RETENTION=true and THREAT_DETECTION_RETENTION_DAYS, and run the scheduler. '
            . 'IP addresses are personal data under GDPR, which requires a storage limit.'
        );
    }

    // ── output ──────────────────────────────────────────────────────────────

    /*
     * Named report* deliberately. Illuminate\Console\Command already defines
     * public warn() and public fail() — and PHP will not let a subclass
     * narrow an inherited method's visibility, so a private fail() here is a
     * fatal error rather than a warning.
     * Prefixing keeps every reporter clear of that namespace for good.
     */

    private function reportPass(string $title): void
    {
        $this->line("  <fg=green>PASS</>  {$title}");
    }

    private function reportWarning(string $title, string $fix): void
    {
        $this->warnings++;
        $this->line("  <fg=yellow>WARN</>  {$title}");
        $this->line("        <fg=gray>{$fix}</>");
    }

    private function reportFailure(string $title, string $fix): void
    {
        $this->failures++;
        $this->line("  <fg=red>FAIL</>  {$title}");
        $this->line("        <fg=gray>{$fix}</>");
    }

    private function summarise(): int
    {
        $this->newLine();

        if ($this->failures > 0) {
            $this->line("  <fg=red;options=bold>{$this->failures} failure(s)</> and {$this->warnings} warning(s). "
                . 'Detection is not working correctly.');
            $this->newLine();

            return self::FAILURE;
        }

        if ($this->warnings > 0) {
            $this->line("  <fg=yellow;options=bold>{$this->warnings} warning(s)</>, no failures. Detection is recording.");
            $this->newLine();

            return self::SUCCESS;
        }

        $this->line('  <fg=green;options=bold>All checks passed.</>');
        $this->newLine();

        return self::SUCCESS;
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    private function migrateHint(): string
    {
        return 'Run: php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate';
    }

    /**
     * Columns from $wanted that the table does not have.
     *
     * Uses hasColumn() per column rather than getColumnListing(), which the
     * schema builder has been reshaping across recent Laravel versions
     * (getColumns() is the newer form). hasColumn() has been stable since
     * forever. It costs one query per column, which is nothing for a
     * diagnostic run by hand.
     *
     * @param  string[]  $wanted
     * @return string[]
     */
    private function missingColumns(string $table, array $wanted): array
    {
        $missing = [];

        foreach ($wanted as $column) {
            try {
                if (!Schema::hasColumn($table, $column)) {
                    $missing[] = $column;
                }
            } catch (\Throwable $e) {
                // Cannot inspect the column: report it rather than claim it is
                // present, since claiming present is the dangerous direction.
                $missing[] = $column;
            }
        }

        return $missing;
    }

    private function tableExists(string $table): bool
    {
        try {
            return Schema::hasTable($table);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * The HTTP kernel's global middleware, or none when it cannot say.
     *
     * @return array<int, mixed>
     */
    private function globalMiddleware(): array
    {
        try {
            /** @var Kernel $kernel the contract: only the concrete HTTP kernel has the methods probed for below */
            $kernel = $this->laravel->make(Kernel::class);

            return method_exists($kernel, 'getGlobalMiddleware') ? $kernel->getGlobalMiddleware() : [];
        } catch (\Throwable) {
            return [];
        }
    }

    private function middlewareIsActive(): bool
    {
        $needles = [ThreatDetectionMiddleware::class, FirewallMiddleware::class, 'threat-detect', 'threat-detection.firewall'];

        foreach ($this->globalMiddleware() as $m) {
            if (in_array($m, $needles, true)) {
                return true;
            }
        }

        try {
            /** @var Kernel $kernel */
            $kernel = $this->laravel->make(Kernel::class);

            if (method_exists($kernel, 'getMiddlewareGroups')) {
                foreach ($kernel->getMiddlewareGroups() as $group) {
                    foreach ((array) $group as $m) {
                        if (in_array($m, $needles, true)) {
                            return true;
                        }
                    }
                }
            }
        } catch (\Throwable $e) {
            // Fall through to the route scan.
        }

        try {
            foreach ($this->laravel->make('router')->getRoutes()->getRoutes() as $route) {
                foreach ($route->gatherMiddleware() as $m) {
                    if (is_string($m) && (in_array($m, $needles, true) || str_starts_with($m, 'threat-detect'))) {
                        return true;
                    }
                }
            }
        } catch (\Throwable $e) {
            // Nothing else to try.
        }

        return false;
    }
}
