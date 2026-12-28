<?php

namespace Dhanush167\ThreatDetection\Http\Middleware;

use Closure;
use Dhanush167\ThreatDetection\Events\RateLimited;
use Dhanush167\ThreatDetection\Firewall\BlockResponder;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Firewall\Posture;
use Dhanush167\ThreatDetection\Limits\BotVerifier;
use Dhanush167\ThreatDetection\Limits\RateLimiter;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Response;

/**
 * Rate limits that need to know who is signed in.
 *
 * The firewall middleware is global and runs before the session, so it cannot
 * count "120 a minute per user". This runs on a route, after authentication:
 *
 *     Route::middleware(['auth', 'threat-detection.limit:api'])->group(...);
 *
 * Name one or more policies from `limits.policies`. A policy that counts by
 * address is already counted by the firewall middleware and is not counted again.
 *
 * It follows the firewall's posture: refuses in `enforce`, records `would_block`
 * in `monitor`, does nothing when the firewall is off, the client is bypassed or
 * the client is a whitelisted address that is not inspected. And it fails open.
 */
class LimitMiddleware
{
    use LogsQuietly;

    public function handle(Request $request, Closure $next, string ...$policies): Response
    {
        try {
            $refusal = $this->check($request, array_values($policies));
        } catch (\Throwable $e) {
            self::logQuietly('error', 'LimitMiddleware Error: ' . $e->getMessage());
            $refusal = null;
        }

        return $refusal ?? $next($request);
    }

    /**
     * @param  array<int, string>  $names
     */
    private function check(Request $request, array $names): ?Response
    {
        $detector = app(ThreatDetectionService::class);
        $ip = $detector->clientIp($request);
        $mode = app(Posture::class)->toward($request, $ip);

        if ($mode === null) {
            return null;
        }

        // The firewall middleware has already counted the ones that need no user.
        $only = array_values(array_filter($names, static fn (string $name): bool => !$request->attributes->get("threat-detection:limited:{$name}")));

        if ($only === [] || app(BotVerifier::class)->exempt($request, $ip)) {
            return null;
        }

        try {
            $shared = app(Escalator::class)->sharedAddress($ip);
        } catch (\Throwable $e) {
            self::logQuietly('error', 'LimitMiddleware could not tell whether the address is shared: ' . $e->getMessage());
            $shared = null;
        }
        $counted = [];
        $breach = app(RateLimiter::class)->check($request, $ip, true, $only, $counted, $shared !== null);

        if ($breach === null) {
            return null;
        }

        $enforced = $mode === 'enforce';

        // See FirewallMiddleware: a per-address limit on a shared address is recorded, not enforced.
        if ($enforced && $breach->byAddress && $shared !== null) {
            $enforced = false;

            try {
                app(Escalator::class)->noteShared($ip, $shared, "The '{$breach->name}' rate limit");
            } catch (\Throwable) {
                // Only a log line.
            }
        }
        $requestId = (string) ($request->attributes->get('threat-detection:request-id') ?? Str::ulid());
        $request->attributes->set('threat-detection:request-id', $requestId);

        $detector->recordFinding($request, $breach->label(), 'medium', 'limits', $enforced ? 'blocked' : 'would_block');

        try {
            event(new RateLimited($ip, $requestId, $breach->kind, $breach->name, $breach->retryAfter, $enforced));
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a listener for RateLimited failed: ' . $e->getMessage());
        }

        return $enforced ? app(BlockResponder::class)->limited($request, $requestId, $breach->retryAfter) : null;
    }
}
