<?php

namespace Dhanush167\ThreatDetection\Jobs;

use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;

/**
 * Who was signed in, for rows that a queued StoreThreatLog writes. Queued behind
 * it: before that job has run there is nothing to add the user to.
 */
class NameThreatLogUser implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 3;

    public function __construct(
        protected string $requestId,
        protected int|string $userId,
    ) {}

    public function handle(): void
    {
        ThreatRecorder::writeUser($this->requestId, $this->userId);
    }
}
