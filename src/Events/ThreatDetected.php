<?php

namespace Dhanush167\ThreatDetection\Events;

use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

class ThreatDetected
{
    use Dispatchable, SerializesModels;

    /**
     * @param  array<string, mixed>  $threatLog
     */
    public function __construct(
        public readonly array $threatLog,
        public readonly ?string $ipAddress = null,
        public readonly ?string $threatLevel = null,
    ) {}
}
