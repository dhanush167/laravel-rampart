<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Edge\EdgeException;
use Dhanush167\ThreatDetection\Edge\EdgeSync;
use Illuminate\Console\Command;

class EdgeSyncCommand extends Command
{
    protected $signature = 'threat-detection:edge-sync
        {--dry-run : Show what would change, and change nothing}
        {--force : Allow removing more than half of the entries this package added}
        {--remove-all : Take every entry this package added off the list (for when you stop syncing); works while syncing is off}';

    protected $description = 'Make the Cloudflare IP List match the long bans (the scheduler runs this every five minutes when it is enabled)';

    public function handle(EdgeSync $sync): int
    {
        if (!$sync->configured()) {
            $this->error('Cloudflare is not configured: set THREAT_DETECTION_CLOUDFLARE_TOKEN, _ACCOUNT and _LIST (see docs/monitoring.md).');

            return 1;
        }

        $removeAll = (bool) $this->option('remove-all');

        if (!$sync->enabled() && !$this->option('dry-run') && !$removeAll) {
            $this->error('Syncing is off. Set THREAT_DETECTION_CLOUDFLARE_SYNC=true, or use --dry-run to see what it would do.');

            return 1;
        }

        try {
            $result = $sync->run((bool) $this->option('dry-run'), (bool) $this->option('force'), $removeAll);
        } catch (EdgeException $e) {
            if (!$this->option('dry-run')) {
                $sync->remember(false, $e->getMessage());
            }

            $this->error($e->getMessage());

            return 1;
        } catch (\Throwable $e) {
            // Whatever the HTTP client says may carry more than we want to print.
            $message = 'The Cloudflare sync failed: ' . class_basename($e);
            $sync->remember(false, $message);
            $this->error($message);

            return 1;
        }

        $this->info("Added {$result['added']}, removed {$result['removed']}, {$result['pending']} waiting for a later run." . ($result['note'] !== '' ? " ({$result['note']})" : ''));

        if ($removeAll && $result['pending'] > 0) {
            $this->line('Cloudflare applies one change at a time: run it again in a minute to remove the rest.');
        }

        return 0;
    }
}
