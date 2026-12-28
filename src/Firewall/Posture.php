<?php

namespace Dhanush167\ThreatDetection\Firewall;

use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Illuminate\Http\Request;

/**
 * How the firewall regards one client: not at all, as something to watch, or as
 * something to act on.
 *
 * Every part of the firewall that needs to know (the middleware, the route
 * limiter, the login listener) asks here, so that "a whitelisted address is
 * never refused" and "a bypassed one is not even counted" are decided in one
 * place and cannot come apart.
 */
final class Posture
{
    public const SKIP = null;

    public const MONITOR = 'monitor';

    public const ENFORCE = 'enforce';

    public function __construct(
        private readonly ThreatDetectionService $detector,
        private readonly EnforcementState $state,
    ) {}

    /** Detection switched on, and for this environment. */
    public static function detectionEnabled(): bool
    {
        return (bool) config('threat-detection.enabled')
            && (!config('threat-detection.enabled_environments')
                || in_array(app()->environment(), config('threat-detection.enabled_environments')));
    }

    /**
     * @return string|null 'monitor' (judge and record, never refuse), 'enforce',
     *                     or null: leave this client alone entirely
     */
    public function toward(Request $request, string $ip): ?string
    {
        if (!self::detectionEnabled() || $this->detector->isBypassed($ip)) {
            return self::SKIP;
        }

        $mode = $this->state->modeFor($request);

        if ($mode === 'off') {
            return self::SKIP;
        }

        if ($this->detector->isWhitelisted($ip)) {
            // The default, and what the whitelist has always meant: not looked at.
            // With `inspect`, looked at and recorded, never refused.
            return config('threat-detection.firewall.whitelist', 'skip') === 'inspect' ? self::MONITOR : self::SKIP;
        }

        return $mode;
    }
}
