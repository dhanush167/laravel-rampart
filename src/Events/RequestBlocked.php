<?php

namespace Dhanush167\ThreatDetection\Events;

/**
 * The firewall refused a request.
 *
 * Dispatched for every refusal, including those of an address that is already
 * banned, so a listener can count them. Log rows are kept to one per address
 * and type per five minutes; this is where each request shows.
 */
class RequestBlocked
{
    /**
     * @param  string  $reason  'score' (it reached the threshold), 'ban' (or cross-site requests stopped for a while) or 'blocklist'
     * @param  array<int, int>  $ruleIds  the rules behind it; empty for a ban or the blocklist
     */
    public function __construct(
        public readonly string $ipAddress,
        public readonly string $requestId,
        public readonly string $reason,
        public readonly int $score = 0,
        public readonly array $ruleIds = [],
        public readonly string $path = '',
    ) {}
}
