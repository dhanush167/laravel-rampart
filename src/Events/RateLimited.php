<?php

namespace Dhanush167\ThreatDetection\Events;

/**
 * A client went over a limit.
 *
 * Dispatched for every request that is over one (and, in monitor mode, for every
 * request that would have been), so a listener can count them. Log rows are kept
 * to one per address and type per five minutes; this is where each request shows.
 */
class RateLimited
{
    /**
     * @param  string  $kind  'policy' (a configured rate limit) or 'login' (the failed-login lock)
     * @param  string  $name  the policy, or what locked the login
     * @param  bool  $enforced  false in monitor mode, where nothing was refused
     */
    public function __construct(
        public readonly string $ipAddress,
        public readonly string $requestId,
        public readonly string $kind,
        public readonly string $name,
        public readonly int $retryAfter,
        public readonly bool $enforced = true,
    ) {}
}
