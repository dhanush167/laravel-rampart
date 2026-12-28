<?php

namespace Dhanush167\ThreatDetection\Events;

/**
 * Failed logins added up to an attack.
 *
 * `kind` is `brute_force` (one address guessing one account), `credential_stuffing`
 * (one address trying many accounts) or `distributed` (many addresses against one
 * account). The last locks nobody out, since locking the account would let an
 * attacker lock out its owner, so this event is the way to act on it: warn the
 * account's owner, ask for a second factor, require a reset.
 *
 * `username` is what was typed into the login form, lower-cased: personal data,
 * and not stored by the package. It is null when the request did not carry one.
 */
class LoginAbuseDetected
{
    public function __construct(
        public readonly string $kind,
        public readonly string $ipAddress,
        public readonly ?string $username,
        public readonly string $requestId,
        public readonly bool $enforced = true,
    ) {}
}
