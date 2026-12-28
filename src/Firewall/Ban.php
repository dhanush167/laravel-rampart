<?php

namespace Dhanush167\ThreatDetection\Firewall;

/**
 * An address the firewall is refusing to serve.
 */
final class Ban
{
    public function __construct(
        public readonly string $address,
        public readonly ?int $expiresAt,
        public readonly ?string $reason = null,
        public readonly ?int $id = null,
        public readonly string $source = 'auto',
    ) {}

    /** Seconds until it lifts, or null for a ban with no end. */
    public function secondsLeft(): ?int
    {
        return $this->expiresAt === null ? null : max(0, $this->expiresAt - now()->getTimestamp());
    }

    public function isActive(): bool
    {
        return $this->expiresAt === null || $this->expiresAt > now()->getTimestamp();
    }
}
