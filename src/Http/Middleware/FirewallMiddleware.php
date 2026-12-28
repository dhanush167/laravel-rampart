<?php

namespace Dhanush167\ThreatDetection\Http\Middleware;

use Closure;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Dhanush167\ThreatDetection\Events\RateLimited;
use Dhanush167\ThreatDetection\Events\RequestBlocked;
use Dhanush167\ThreatDetection\Firewall\Ban;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\BlockResponder;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Firewall\Posture;
use Dhanush167\ThreatDetection\Limits\AuthAbuse;
use Dhanush167\ThreatDetection\Limits\BotVerifier;
use Dhanush167\ThreatDetection\Limits\Breach;
use Dhanush167\ThreatDetection\Limits\RateLimiter;
use Dhanush167\ThreatDetection\Limits\ScannerWatch;
use Dhanush167\ThreatDetection\Rules\Decision;
use Dhanush167\ThreatDetection\Stats\TrafficStats;
use Dhanush167\ThreatDetection\Stats\WatchMarks;
use Dhanush167\ThreatDetection\Support\CrossSite;
use Dhanush167\ThreatDetection\Support\UserKey;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;

/**
 * Detection, and, when it is switched on, refusal.
 *
 * Everything ThreatDetectionMiddleware does, in the same order, plus a decision
 * at the end of it. In `monitor` mode (the default) that decision is only
 * recorded: rows say `would_block` where a request would have been refused, and
 * nothing is ever refused. In `enforce` mode a request is refused when the part
 * of its anomaly score that is allowed to block reaches the threshold, and an
 * address that keeps being refused is banned.
 *
 * Its failure policy is to let the request through. An exception anywhere in
 * here, a ban list that cannot be read, a counter that is down: the request is
 * served, the error is logged. A firewall that fails closed turns its own
 * outage into the site's.
 *
 * Register it globally in place of ThreatDetectionMiddleware, with append(), so
 * that TrustProxies has already run and the client address can be trusted.
 */
class FirewallMiddleware extends ThreatDetectionMiddleware
{
    /*
     * The firewall's own parts are fetched from the container when they are
     * needed, inside the guarded section, rather than injected. A dependency
     * that cannot be built would otherwise fail while the middleware is being
     * created, outside any try, and the request would become a 500: the one
     * outcome a fail-open firewall must not have. The constructor is the same as
     * ThreatDetectionMiddleware's for the same reason.
     */

    protected function state(): EnforcementState
    {
        return app(EnforcementState::class);
    }

    protected function bans(): BanStore
    {
        return app(BanStore::class);
    }

    protected function escalator(): Escalator
    {
        return app(Escalator::class);
    }

    protected function responder(): BlockResponder
    {
        return app(BlockResponder::class);
    }

    protected function posture(): Posture
    {
        return app(Posture::class);
    }

    /**
     * Count something for the dashboard. Collected in memory and written after the
     * response; a statistics failure is never the request's.
     */
    private function count(string $measure): void
    {
        try {
            app(TrafficStats::class)->count($measure);
        } catch (\Throwable) {
            // A count is not worth a failure.
        }
    }

    public function handle(Request $request, Closure $next): Response
    {
        // Registered twice (or alongside the passive middleware), this runs
        // its own work once. $next is called in exactly one place, outside the try.
        if ($request->attributes->get('threat-detection:screened') === 'firewall') {
            return $next($request);
        }

        $previously = $request->attributes->get('threat-detection:screened');
        $request->attributes->set('threat-detection:screened', 'firewall');

        try {
            $refusal = $this->screen($request, $previously === 'passive');
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware Error: ' . $e->getMessage());
            $refusal = null;
        }

        $response = $refusal ?? $next($request);

        if ($refusal === null) {
            $this->afterResponse($request, $response);

            // Not when the passive middleware scanned the request first: its rows
            // never say `would_block`, so it was not the firewall that watched.
            if ($previously !== 'passive') {
                $this->completeRecord($request);
            }
        }

        return $response;
    }

    /**
     * What the log needs to be judged by, and only has once the application has
     * answered: who was signed in, and that the firewall was here to see it.
     * For a request that left a row, and written after the response.
     */
    private function completeRecord(Request $request): void
    {
        if (!$request->attributes->get('threat-detection:recorded')) {
            return;
        }

        try {
            $requestId = (string) $request->attributes->get('threat-detection:request-id');
            $userId = UserKey::afterResponse($request);

            // Once only: the framework never clears its terminating callbacks.
            $done = false;

            app()->terminating(function () use (&$done, $requestId, $userId): void {
                if ($done) {
                    return;
                }

                $done = true;

                try {
                    app(WatchMarks::class)->mark();

                    if ($userId !== null) {
                        app(ThreatRecorder::class)->nameUser($requestId, $userId);
                    }
                } catch (\Throwable $e) {
                    self::logOnce('complete-record', 'error', 'FirewallMiddleware could not add the user to a log row: ' . $e->getMessage());
                }
            });
        } catch (\Throwable $e) {
            self::logOnce('signed-in-user', 'error', 'FirewallMiddleware could not tell who was signed in: ' . $e->getMessage());
        }
    }

    /**
     * Once the application has answered: the one thing that can only be known now.
     *
     * A 404 is the application saying "no such page", and a scanner is a client
     * that hears it again and again. This only reads the response; it never changes
     * it, and a failure here is logged and nothing more.
     */
    private function afterResponse(Request $request, Response $response): void
    {
        try {
            $mode = $request->attributes->get('threat-detection:mode');

            if ($response->getStatusCode() !== 404 || !in_array($mode, ['monitor', 'enforce'], true) || !app(ScannerWatch::class)->enabled()) {
                return;
            }

            $ip = $this->detector->clientIp($request);

            if (!$this->isCrawler($request, $ip) && app(ScannerWatch::class)->notFound($ip, CrossSite::embedded($request))) {
                $this->scannerFound($request, $ip, $mode, 'a run of pages that do not exist');
            }
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware could not count a 404: ' . $e->getMessage());
        }
    }

    /**
     * A response to refuse the request with, or null to let it through.
     *
     * @param  bool  $alreadyScanned  the passive middleware ran first and the request has its decision already
     */
    private function screen(Request $request, bool $alreadyScanned): ?Response
    {
        $ip = $this->detector->clientIp($request);
        $mode = $this->posture()->toward($request, $ip);

        // Not detecting here, bypassed, off, or a whitelisted address that is
        // not to be inspected: leave the request entirely alone.
        if ($mode === null) {
            return null;
        }

        $uri = ltrim($request->path(), '/');
        $requestId = (string) ($request->attributes->get('threat-detection:request-id') ?? Str::ulid());
        $request->attributes->set('threat-detection:request-id', $requestId);

        // Standing refusals first, before any scanning: a banned address costs
        // one lookup, not a pass through the rules. And before skip_paths, which
        // says a path is not worth scanning, not that a banned client may use it.
        if ($mode === 'enforce' && ($refusal = $this->standingRefusal($request, $ip, $requestId)) !== null) {
            return $refusal;
        }

        if ($this->isSkipped($uri)) {
            return null;
        }

        $this->count('requests');
        $request->attributes->set('threat-detection:mode', $mode);

        // What one request cannot show, and what is cheapest to refuse: a client
        // that is too fast, or locked out of logging in. Decided before the
        // request is scanned, so a flood does not cost a pass through the rules.
        // A counter that cannot be read must cost the count, not the scan.
        try {
            if (($limited = $this->limits($request, $ip, $mode, $requestId)) !== null) {
                return $limited;
            }
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware could not check the limits: ' . $e->getMessage());
        }

        if (!$alreadyScanned && $this->inOnlyPaths($uri)) {
            try {
                $this->analyse($request, $uri);
            } catch (\Throwable $e) {
                // Recording failed (the table, the queue). The decision is made
                // before anything is written, so it can still be acted on: an
                // attack must not get through because the log was unwell.
                self::logQuietly('error', 'ThreatDetectionMiddleware Error: ' . $e->getMessage());
            }
        }

        // A request for a path on the probe list is not an attack on its own. A
        // run of them is a scanner.
        try {
            if ($request->attributes->has('threat-detection:probe') && app(ScannerWatch::class)->enabled()
                && !$this->isCrawler($request, $ip) && app(ScannerWatch::class)->probe($ip, CrossSite::embedded($request))) {
                $this->scannerFound($request, $ip, $mode, 'a run of requests for paths that are only ever probed');
            }
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware could not count a probe: ' . $e->getMessage());
        }

        $decision = $this->detector->decisionFor($request);

        if ($decision !== null) {
            $this->count('detected');

            foreach ($decision->ruleIds as $id) {
                $this->count("rule:{$id}");
            }

            if ($mode === 'monitor' && $decision->shouldBlock()) {
                $this->count('would_block');
            }
        }

        if ($mode !== 'enforce' || $decision === null || !$decision->shouldBlock()) {
            return null;
        }

        $retryAfter = null;

        try {
            $retryAfter = CrossSite::embedded($request)
                ? $this->escalator()->strikeCrossSite($ip)
                : $this->escalator()->strike($ip, $decision)?->secondsLeft();
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware could not count the refusal: ' . $e->getMessage());
        }

        return $this->refuse($request, $ip, 'score', $decision->requestId, $decision, $retryAfter);
    }

    /** The refusal for an address that is banned or blocklisted, whatever it asked for; null for any other. */
    private function standingRefusal(Request $request, string $ip, string $requestId): ?Response
    {
        if (($ban = $this->bans()->find($ip)) !== null) {
            $this->count('requests');
            $this->countBanHit($ban);

            return $this->refuse($request, $ip, 'ban', $requestId, null, $ban->secondsLeft());
        }

        if ($this->detector->isBlocklisted($ip)) {
            $this->count('requests');

            return $this->refuse($request, $ip, 'blocklist', $requestId, null, null);
        }

        if (CrossSite::embedded($request) && $this->holdsCrossSite($ip)) {
            $this->count('requests');

            return $this->refuse($request, $ip, 'ban', $requestId, null, null);
        }

        return null;
    }

    /** A counter that cannot be read must not cost the scan that comes next. */
    private function holdsCrossSite(string $ip): bool
    {
        try {
            return $this->escalator()->holdsCrossSite($ip);
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware could not read the cross-site count: ' . $e->getMessage());

            return false;
        }
    }

    /**
     * The login lock, then the rate-limit policies. A response when the client is
     * over one and the firewall is enforcing; null otherwise, having recorded it
     * (as `would_block`) when it is only monitoring.
     */
    private function limits(Request $request, string $ip, string $mode, string $requestId): ?Response
    {
        $breach = null;
        $abuse = app(AuthAbuse::class);
        $shared = $this->sharedAddress($ip);

        if ($abuse->enabled() && $abuse->isLoginAttempt($request)) {
            $retry = $abuse->lockedFor($ip, $abuse->hash($abuse->username($request)));
            $breach = $retry === null ? null : new Breach('login', 'failed logins', $retry);
        }

        $limiter = app(RateLimiter::class);

        // A verified crawler is not rate limited: it crawls fast. Asked only when
        // there is a policy to be exempt from, since asking can start a DNS check.
        if ($breach === null && $limiter->policies() !== [] && !$this->isCrawler($request, $ip)) {
            $counted = [];
            $breach = $limiter->check($request, $ip, false, null, $counted, $shared !== null);

            foreach ($counted as $name) {
                $request->attributes->set("threat-detection:limited:{$name}", true);
            }
        }

        if ($breach === null) {
            return null;
        }

        $enforced = $mode === 'enforce';

        // An address that everyone behind a proxy shares: refusing it would refuse
        // all of them, so the breach is recorded and the request let through.
        if ($enforced && $breach->byAddress && $shared !== null) {
            $enforced = false;

            try {
                $this->escalator()->noteShared($ip, $shared, $breach->kind === 'login' ? 'A login lock' : "The '{$breach->name}' rate limit");
            } catch (\Throwable) {
                // Only a log line.
            }
        }

        $this->count($enforced ? 'limited' : 'would_block');

        $this->detector->recordFinding($request, $breach->label(), 'medium', 'limits', $enforced ? 'blocked' : 'would_block');

        try {
            event(new RateLimited($ip, $requestId, $breach->kind, $breach->name, $breach->retryAfter, $enforced));
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a listener for RateLimited failed: ' . $e->getMessage());
        }

        return $enforced ? $this->responder()->limited($request, $requestId, $breach->retryAfter) : null;
    }

    /**
     * Why this address is shared by many clients, or null. A part that cannot be
     * built answers null, so limits work as they did rather than the request
     * failing open past them.
     */
    private function sharedAddress(string $ip): ?string
    {
        try {
            return $this->escalator()->sharedAddress($ip);
        } catch (\Throwable $e) {
            self::logQuietly('error', 'FirewallMiddleware could not tell whether the address is shared: ' . $e->getMessage());

            return null;
        }
    }

    /** Whether to leave this client out of the rate and scanner counters: a verified search-engine crawler. */
    private function isCrawler(Request $request, string $ip): bool
    {
        return app(BotVerifier::class)->exempt($request, $ip);
    }

    /**
     * An address that walks the site: recorded, and in enforce mode banned.
     */
    private function scannerFound(Request $request, string $ip, string $mode, string $what): void
    {
        $enforced = $mode === 'enforce';
        $requestId = (string) ($request->attributes->get('threat-detection:request-id') ?? Str::ulid());

        // Banned first, so the row can say what actually happened: an address a
        // safeguard refuses to ban (a private one, a Cloudflare edge) was noticed
        // and not acted on, and "blocked" would be untrue.
        // Broken links on somebody else's page stop only what that page can send.
        $stopped = $enforced && (CrossSite::embedded($request)
            ? $this->escalator()->holdCrossSite($ip) !== null
            : $this->escalator()->banNow($ip, [910055], $requestId, 'Scanner: ' . $what) !== null);

        $this->detector->recordFinding($request, 'Scanner Behaviour', 'medium', 'limits', !$enforced ? 'would_block' : ($stopped ? 'blocked' : 'logged'));
    }

    private function refuse(Request $request, string $ip, string $reason, string $requestId, ?Decision $decision, ?int $retryAfter): Response
    {
        $this->count($reason === 'score' ? 'blocked' : 'banned');

        try {
            event(new RequestBlocked($ip, $requestId, $reason, $decision->score ?? 0, $decision->ruleIds ?? [], '/' . ltrim($request->path(), '/')));
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a listener for RequestBlocked failed, and the request was refused without it: ' . $e->getMessage());
        }

        return $this->responder()->respond($request, $requestId, $retryAfter);
    }

    /** Counted in the counter store, never in the database: a banned address may send thousands of requests. */
    private function countBanHit(Ban $ban): void
    {
        try {
            CounterStoreFactory::resolve()?->hit('ban-hits:' . $ban->address, $ban->secondsLeft() ?? 86400);
        } catch (\Throwable) {
            // A count of refusals is not worth a failure.
        }
    }
}
