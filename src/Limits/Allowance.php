<?php

namespace Dhanush167\ThreatDetection\Limits;

/**
 * Where a client stands against one limit, after this request was counted.
 */
final class Allowance
{
    public function __construct(
        public readonly int $limit,
        public readonly float $used,
        public readonly int $retryAfter,
    ) {}

    public function exceeded(): bool
    {
        return $this->used > $this->limit;
    }

    public function remaining(): int
    {
        return max(0, (int) floor($this->limit - $this->used));
    }
}
