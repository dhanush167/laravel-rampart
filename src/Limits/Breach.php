<?php

namespace Dhanush167\ThreatDetection\Limits;

/**
 * A limit that a client has gone over.
 */
final class Breach
{
    /**
     * @param  string  $kind  'policy' (a configured rate limit) or 'login' (the failed-login lock)
     * @param  string  $name  the policy's name, or what locked the login
     */
    public function __construct(
        public readonly string $kind,
        public readonly string $name,
        public readonly int $retryAfter,
        public readonly int $limit = 0,
        // Counted against the client's address (a login lock, or a policy whose
        // `by` includes 'ip'). Such a breach is not acted on when the address is
        // shared by everyone behind a proxy: see Escalator::sharedAddress().
        public readonly bool $byAddress = true,
    ) {}

    /** The label a recorded finding carries. */
    public function label(): string
    {
        return $this->kind === 'login' ? 'Login Locked' : 'Rate Limit Exceeded';
    }
}
