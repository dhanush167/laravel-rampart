<?php

namespace Dhanush167\ThreatDetection\Jobs;

use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Dhanush167\ThreatDetection\Notifications\ThreatAlertSlack;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\DB;

class StoreThreatLog implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, LogsQuietly, Queueable, SerializesModels;

    public int $tries = 3;

    /**
     * @var array<int, int>
     */
    public array $backoff = [10, 30];

    /**
     * @param  array<int, array<string, mixed>>  $logData
     * @param  ?array{alert_data: array<string, mixed>}  $notificationData
     */
    public function __construct(
        protected array $logData,
        protected ?array $notificationData = null,
    ) {}

    public function handle(): void
    {
        try {
            // The rule columns are left out here, where the database is, if the
            // table does not have them yet.
            DB::table(config('threat-detection.table_name', 'threat_logs'))
                ->insert(ThreatRecorder::writableRows($this->logData));

            if ($this->notificationData) {
                $this->sendNotification();
            }
        } catch (\Throwable $e) {
            self::logQuietly('error', 'StoreThreatLog job failed: ' . $e->getMessage());
            throw $e;
        }
    }

    private function sendNotification(): void
    {
        try {
            // Read when the job runs, not carried in it: the URL is a credential,
            // and the job's payload is stored by the queue.
            $webhookUrl = config('threat-detection.notifications.slack_webhook');
            $alert = $this->notificationData['alert_data'] ?? null;

            if (!$webhookUrl || $alert === null) {
                return;
            }

            ThreatAlertSlack::send($webhookUrl, $alert);
        } catch (\Throwable $e) {
            // Quietly: the rows are written, and a log that cannot be opened
            // must not fail the job now — the queue would retry it and write
            // them again.
            self::logQuietly('error', 'StoreThreatLog notification failed: ' . $e->getMessage());
        }
    }
}
