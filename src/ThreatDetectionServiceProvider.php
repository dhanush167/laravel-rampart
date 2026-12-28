<?php

namespace Dhanush167\ThreatDetection;

use Dhanush167\ThreatDetection\Alerts\AlertDispatcher;
use Dhanush167\ThreatDetection\Alerts\AlertListener;
use Dhanush167\ThreatDetection\Console\Commands\BanCommand;
use Dhanush167\ThreatDetection\Console\Commands\BansCommand;
use Dhanush167\ThreatDetection\Console\Commands\DigestCommand;
use Dhanush167\ThreatDetection\Console\Commands\DoctorCommand;
use Dhanush167\ThreatDetection\Console\Commands\EdgeSyncCommand;
use Dhanush167\ThreatDetection\Console\Commands\EnforcementCommand;
use Dhanush167\ThreatDetection\Console\Commands\EnrichThreatLogsCommand;
use Dhanush167\ThreatDetection\Console\Commands\ExcludeCommand;
use Dhanush167\ThreatDetection\Console\Commands\ExportBlocklistCommand;
use Dhanush167\ThreatDetection\Console\Commands\ExportFail2banCommand;
use Dhanush167\ThreatDetection\Console\Commands\PurgeThreatLogsCommand;
use Dhanush167\ThreatDetection\Console\Commands\ReadyCommand;
use Dhanush167\ThreatDetection\Console\Commands\RollupCommand;
use Dhanush167\ThreatDetection\Console\Commands\RulesCommand;
use Dhanush167\ThreatDetection\Console\Commands\ThreatStatsCommand;
use Dhanush167\ThreatDetection\Console\Commands\UnbanCommand;
use Dhanush167\ThreatDetection\Console\Commands\UnlockCommand;
use Dhanush167\ThreatDetection\Edge\EdgeSync;
use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Events\LoginAbuseDetected;
use Dhanush167\ThreatDetection\Events\ThreatDetected;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\BlockResponder;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Firewall\Posture;
use Dhanush167\ThreatDetection\Http\Controllers\MetricsController;
use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\LimitMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Limits\AuthAbuse;
use Dhanush167\ThreatDetection\Limits\AuthAbuseListener;
use Dhanush167\ThreatDetection\Limits\BotVerifier;
use Dhanush167\ThreatDetection\Limits\DnsLookup;
use Dhanush167\ThreatDetection\Limits\RateLimiter;
use Dhanush167\ThreatDetection\Limits\ScannerWatch;
use Dhanush167\ThreatDetection\Limits\SystemDnsLookup;
use Dhanush167\ThreatDetection\Services\ActorRiskScorer;
use Dhanush167\ThreatDetection\Services\ActorSignalRecorder;
use Dhanush167\ThreatDetection\Services\ConfidenceScorer;
use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Services\ProbeDetectorService;
use Dhanush167\ThreatDetection\Services\ThreatCorrelationService;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Dhanush167\ThreatDetection\Stats\TrafficStats;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;

class ThreatDetectionServiceProvider extends ServiceProvider
{
    use LogsQuietly;

    public function register(): void
    {
        $this->mergeConfigFrom(
            __DIR__ . '/../config/threat-detection.php',
            'threat-detection'
        );

        $this->app->singleton(ClientIpResolver::class, fn () => new ClientIpResolver);
        $this->app->singleton(BanStore::class, fn () => new BanStore);
        $this->app->singleton(EnforcementState::class, fn () => new EnforcementState);
        $this->app->singleton(BlockResponder::class, fn () => new BlockResponder);
        $this->app->singleton(DnsLookup::class, fn () => new SystemDnsLookup);
        $this->app->singleton(BotVerifier::class, fn ($app) => new BotVerifier($app->make(DnsLookup::class)));
        $this->app->singleton(RateLimiter::class, fn () => new RateLimiter);
        $this->app->singleton(AuthAbuse::class, fn () => new AuthAbuse);
        $this->app->singleton(ScannerWatch::class, fn () => new ScannerWatch);
        $this->app->singleton(TrafficStats::class, fn () => new TrafficStats);
        $this->app->singleton(StatsRollup::class, fn () => new StatsRollup);
        $this->app->singleton(TrafficReport::class, fn () => new TrafficReport);
        $this->app->singleton(Posture::class, fn ($app) => new Posture($app->make(ThreatDetectionService::class), $app->make(EnforcementState::class)));
        $this->app->singleton(Escalator::class, fn ($app) => new Escalator($app->make(BanStore::class), $app->make(ClientIpResolver::class)));
        $this->app->singleton(ConfidenceScorer::class, fn () => new ConfidenceScorer);
        $this->app->singleton(ExclusionRuleService::class, fn () => new ExclusionRuleService);
        $this->app->singleton(ProbeDetectorService::class, fn () => new ProbeDetectorService);
        $this->app->singleton(ThreatCorrelationService::class, fn () => new ThreatCorrelationService);
        $this->app->singleton(ActorSignalRecorder::class, fn () => new ActorSignalRecorder);
        $this->app->singleton(ActorRiskScorer::class, fn () => new ActorRiskScorer);

        $this->app->singleton('threat-detection', function ($app) {
            return new ThreatDetectionService(
                $app->make(ConfidenceScorer::class),
                $app->make(ExclusionRuleService::class),
                $app->make(ThreatCorrelationService::class),
                null,
                $app->make(ClientIpResolver::class)
            );
        });

        $this->app->singleton(AlertDispatcher::class);

        $this->app->singleton(ThreatDetectionService::class, function ($app) {
            return $app->make('threat-detection');
        });
    }

    public function boot(): void
    {
        $this->registerPublishes();
        $this->registerMiddleware();
        $this->registerRoutes();
        $this->registerDefaultGates();
        $this->registerCommands();
        $this->registerViews();
        $this->registerSchedule();
        $this->registerStatsSchedule();
        $this->registerDigestSchedule();
        $this->registerEdgeSchedule();
        $this->registerAuthListeners();
    }

    /**
     * Laravel's own login events feed the failed-login protection. Listened to
     * whether or not the protection is switched on: the listener checks that
     * itself, so that turning it on needs no restart of a queue worker or a
     * cached event map.
     */
    protected function registerAuthListeners(): void
    {
        Event::listen(Failed::class, [AuthAbuseListener::class, 'failed']);
        Event::listen(Login::class, [AuthAbuseListener::class, 'login']);

        // The alerts. Each handler builds nothing up front and swallows its own errors.
        Event::listen(IpBanned::class, [AlertListener::class, 'banned']);
        Event::listen(LoginAbuseDetected::class, [AlertListener::class, 'loginAbuse']);
        Event::listen(ThreatDetected::class, [AlertListener::class, 'detected']);
    }

    protected function registerPublishes(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/threat-detection.php' => config_path('threat-detection.php'),
            ], 'threat-detection-config');

            $this->publishes($this->migrationsToPublish(), 'threat-detection-migrations');

            if (is_dir(__DIR__ . '/../resources/views')) {
                $this->publishes([
                    __DIR__ . '/../resources/views' => resource_path('views/vendor/threat-detection'),
                ], 'threat-detection-views');
            }
        }
    }

    /**
     * Build the migration publish map, skipping any migration already present
     * in the host app so re-running vendor:publish does not create duplicate
     * timestamped copies of the same table migration.
     *
     * @return array<string, string>
     */
    protected function migrationsToPublish(): array
    {
        $stubs = [
            'create_threat_logs_table' => __DIR__ . '/../database/migrations/create_threat_logs_table.php.stub',
            'create_threat_exclusion_rules_table' => __DIR__ . '/../database/migrations/create_threat_exclusion_rules_table.php.stub',
            'create_threat_actor_signals_table' => __DIR__ . '/../database/migrations/create_threat_actor_signals_table.php.stub',
            'add_indexes_to_threat_logs_table' => __DIR__ . '/../database/migrations/add_indexes_to_threat_logs_table.php.stub',
            'add_rule_columns_to_threat_logs_table' => __DIR__ . '/../database/migrations/add_rule_columns_to_threat_logs_table.php.stub',
            'add_scoping_to_threat_exclusion_rules' => __DIR__ . '/../database/migrations/add_scoping_to_threat_exclusion_rules.php.stub',
            'create_threat_stats_minute_table' => __DIR__ . '/../database/migrations/create_threat_stats_minute_table.php.stub',
            'create_threat_bans_table' => __DIR__ . '/../database/migrations/create_threat_bans_table.php.stub',
        ];

        $map = [];
        $offset = 0;
        foreach ($stubs as $name => $stub) {
            // Already published (matches *_<name>.php)? Skip it.
            if (!empty(glob(database_path('migrations/*_' . $name . '.php')))) {
                continue;
            }
            $map[$stub] = database_path('migrations/' . date('Y_m_d_His', time() + $offset) . '_' . $name . '.php');
            $offset++;
        }

        return $map;
    }

    protected function registerMiddleware(): void
    {
        /** @var Router $router */
        $router = $this->app->make(Router::class);
        $router->aliasMiddleware('threat-detect', ThreatDetectionMiddleware::class);
        $router->aliasMiddleware('threat-detection.firewall', FirewallMiddleware::class);
        $router->aliasMiddleware('threat-detection.limit', LimitMiddleware::class);
        $router->aliasMiddleware('threat-detection.authorize', AuthorizeThreatDetection::class);
    }

    /**
     * Two places the same endpoints live, and why.
     *
     * The dashboard is a page in the browser that makes requests with the
     * session cookie it was opened with. Laravel's `api` group has no session,
     * so endpoints mounted there never see that cookie and every request the
     * page made came back 401 on an app without Sanctum. The dashboard's data
     * is therefore served from under the dashboard's own path, in `web`.
     *
     * The REST API is for external clients and is off by default. It stays in
     * the `api` group; add `auth:sanctum` (or whatever you authenticate tokens
     * with) to api.middleware.
     *
     * Both are followed by the viewThreatDetection check, and the write routes
     * by manageThreatDetection as well.
     */
    protected function registerRoutes(): void
    {
        $router = $this->app->make(Router::class);

        if (config('threat-detection.api.enabled', false)) {
            $middleware = array_values((array) config('threat-detection.api.middleware', ['api']));

            $throttle = config('threat-detection.api.throttle');
            if ($throttle) {
                array_unshift($middleware, "throttle:{$throttle}");
            }

            $middleware[] = 'threat-detection.authorize:view';

            $router->group([
                'prefix' => config('threat-detection.api.prefix', 'api/threat-detection'),
                'middleware' => $middleware,
            ], fn () => $this->loadRoutesFrom(__DIR__ . '/../routes/endpoints.php'));
        }

        // Not behind the dashboard's gate or session: a scraper has neither. It is
        // closed by its own token (see MetricsController).
        if (filter_var(config('threat-detection.metrics.enabled', false), FILTER_VALIDATE_BOOLEAN)) {
            $router->get(trim((string) config('threat-detection.metrics.path', 'threat-detection/metrics'), '/'), [MetricsController::class, 'show'])
                ->name('threat-detection.metrics');
        }

        if (config('threat-detection.dashboard.enabled', false)) {
            $middleware = array_values((array) config('threat-detection.dashboard.middleware', ['web']));
            $middleware[] = 'threat-detection.authorize:view';

            $router->group([
                'prefix' => config('threat-detection.dashboard.path', 'threat-detection'),
                'middleware' => $middleware,
            ], fn () => $this->loadRoutesFrom(__DIR__ . '/../routes/web.php'));
        }
    }

    /**
     * Define the two gates unless the application has. They allow the `local`
     * environment and nothing else, so an install that never defines them
     * denies everyone in production instead of exposing attacker IPs and
     * payloads to whoever finds the URL.
     *
     * Deferred to `booted` so a gate the application defines in its own
     * provider's boot() is seen, whatever order the providers load in.
     */
    protected function registerDefaultGates(): void
    {
        $this->app->booted(function () {
            $defaults = [];

            foreach ([AuthorizeThreatDetection::VIEW, AuthorizeThreatDetection::MANAGE] as $ability) {
                if (Gate::has($ability)) {
                    continue;
                }

                $callback = fn (?Authenticatable $user = null): bool => $this->app->environment('local');

                Gate::define($ability, $callback);
                $defaults[$ability] = $callback;
            }

            // Kept so `threat-detection:doctor` can tell whether the application
            // has since replaced them: a gate that is no longer this callback
            // is the application's.
            $this->app->instance('threat-detection.default-gates', $defaults);
        });
    }

    protected function registerCommands(): void
    {
        if ($this->app->runningInConsole()) {
            $this->commands([
                EnrichThreatLogsCommand::class,
                ThreatStatsCommand::class,
                PurgeThreatLogsCommand::class,
                ExportFail2banCommand::class,
                ExportBlocklistCommand::class,
                DoctorCommand::class,
                RulesCommand::class,
                ExcludeCommand::class,
                BanCommand::class,
                UnbanCommand::class,
                BansCommand::class,
                EnforcementCommand::class,
                UnlockCommand::class,
                RollupCommand::class,
                DigestCommand::class,
                EdgeSyncCommand::class,
                ReadyCommand::class,
            ]);
        }
    }

    protected function registerViews(): void
    {
        if (is_dir(__DIR__ . '/../resources/views')) {
            $this->loadViewsFrom(__DIR__ . '/../resources/views', 'threat-detection');
        }
    }

    /**
     * The retention period in whole days, or null when the configured value
     * is not one (1 or more). Shared with `doctor`.
     */
    public static function retentionDays(): ?int
    {
        $days = filter_var(config('threat-detection.retention.days', 90), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return $days === false ? null : $days;
    }

    /**
     * The rollup, every minute, when statistics are on. It is told to say nothing
     * when it has nothing to work with (no counters, no table yet), so an install
     * that has not set those up does not get a failing scheduled task.
     */
    protected function registerStatsSchedule(): void
    {
        $this->app->booted(function () {
            if (!filter_var(config('threat-detection.stats.enabled', true), FILTER_VALIDATE_BOOLEAN)) {
                return;
            }

            $this->app->make(Schedule::class)
                ->command('threat-detection:rollup --if-ready')
                ->everyMinute()
                ->withoutOverlapping()
                ->runInBackground();
        });
    }

    /** The Cloudflare reconcile, every five minutes, only when it is switched on and has what it needs. */
    protected function registerEdgeSchedule(): void
    {
        $this->app->booted(function () {
            $sync = $this->app->make(EdgeSync::class);

            if (!$sync->enabled() || !$sync->configured()) {
                return;
            }

            $this->app->make(Schedule::class)
                ->command('threat-detection:edge-sync --no-interaction')
                ->everyFiveMinutes()
                ->withoutOverlapping()
                ->runInBackground();
        });
    }

    /** The digest, hourly by default, only when switched on and a channel could take it. */
    protected function registerDigestSchedule(): void
    {
        $this->app->booted(function () {
            if (!filter_var(config('threat-detection.alerts.digest.enabled', false), FILTER_VALIDATE_BOOLEAN)) {
                return;
            }

            $minutes = max(1, min(1440, (int) config('threat-detection.alerts.digest.minutes', 60)));

            $this->app->make(Schedule::class)
                ->command('threat-detection:digest --no-interaction')
                ->cron($minutes >= 60 ? '0 */' . max(1, intdiv($minutes, 60)) . ' * * *' : "*/{$minutes} * * * *")
                ->withoutOverlapping()
                ->runInBackground();
        });
    }

    protected function registerSchedule(): void
    {
        if (!config('threat-detection.retention.enabled', false)) {
            return;
        }

        $this->app->booted(function () {
            $days = self::retentionDays();

            /*
             * Scheduled only for a whole number of days, 1 or more. The value
             * comes from .env and used to be cast with (int): "ninety" became
             * 0 and "-1" a cutoff in the future, and either one purged every
             * row, every night. Nothing is purged until it is fixed, and
             * `doctor` reports it.
             */
            if ($days === null) {
                if ($this->app->runningInConsole()) {
                    self::logQuietly('warning', 'Threat detection: retention is on but THREAT_DETECTION_RETENTION_DAYS is not a whole '
                        . 'number of days (1 or more), so no purge is scheduled.');
                }

                return;
            }

            $schedule = $this->app->make(Schedule::class);

            /*
             * --no-interaction is not decoration.
             *
             * threat-detection:purge asks for confirmation before deleting.
             * Symfony only marks input non-interactive when --no-interaction
             * or -n is present — it does not sniff for a TTY — and the
             * scheduler builds a plain `artisan threat-detection:purge` with
             * no such flag. Under cron the prompt therefore reads EOF and the
             * purge cancels itself, every night, silently: retention appears
             * configured and threat_logs grows without bound.
             */
            $schedule->command("threat-detection:purge --days={$days} --no-interaction")
                ->daily()
                ->at('02:00')
                ->withoutOverlapping()
                ->runInBackground();
        });
    }
}
