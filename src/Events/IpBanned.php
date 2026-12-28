<?php

namespace Dhanush167\ThreatDetection\Events;

use Dhanush167\ThreatDetection\Firewall\Ban;

/** An address was banned, by escalation or by hand. */
class IpBanned
{
    /**
     * @param  array<int, int>  $ruleIds
     */
    public function __construct(
        public readonly Ban $ban,
        public readonly array $ruleIds = [],
        public readonly ?string $requestId = null,
    ) {}
}
