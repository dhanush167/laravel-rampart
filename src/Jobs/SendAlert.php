<?php

namespace Dhanush167\ThreatDetection\Jobs;

use Dhanush167\ThreatDetection\Alerts\Alert;
use Dhanush167\ThreatDetection\Alerts\AlertDispatcher;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;

/**
 * One alert, to one channel, from the queue.
 *
 * Carries the alert's text and the channel's *name*. The channel's URL and secret
 * are read from config when the job runs, because a queue stores its payload, and
 * so does `failed_jobs`.
 */
class SendAlert implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, LogsQuietly, Queueable;

    public int $tries = 3;

    /** @var array<int, int> */
    public array $backoff = [10, 60];

    /**
     * @param  array<string, mixed>  $alert
     */
    public function __construct(protected string $channel, protected array $alert) {}

    public function handle(AlertDispatcher $dispatcher): void
    {
        try {
            $dispatcher->sendTo($this->channel, Alert::fromArray($this->alert));
        } catch (\Throwable $e) {
            $message = $dispatcher->clean($e->getMessage());

            self::logQuietly('error', "Threat detection: the {$this->channel} alert failed and will be retried: {$message}");

            // Rethrown with the cleaned message, so failed_jobs never holds the URL.
            throw new \RuntimeException($message);
        }
    }
}
