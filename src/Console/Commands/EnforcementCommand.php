<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Console\Commands\Concerns\ParsesDurations;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Illuminate\Console\Command;

class EnforcementCommand extends Command
{
    use ParsesDurations;

    protected $signature = 'threat-detection:enforcement
        {action=status : status, pause or resume}
        {--for= : With pause: how long (30m, 2h, 1d). Without it the pause lasts until resume}';

    protected $description = 'Show the firewall mode, or pause enforcement (detection goes on) and resume it. The emergency stop.';

    public function handle(EnforcementState $state, BanStore $bans): int
    {
        return match ($this->argText('action')) {
            'status' => $this->status($state, $bans),
            'pause' => $this->pause($state),
            'resume' => $this->resume($state),
            default => $this->usage(),
        };
    }

    private function status(EnforcementState $state, BanStore $bans): int
    {
        $configured = $state->configured();
        $paused = $state->isPaused();
        $effective = $configured === 'enforce' && $paused ? 'monitor (paused)' : $configured;

        $this->line("  Configured mode   {$configured}");
        $this->line("  Right now         {$effective}");
        $this->line('  Counters          ' . (CounterStoreFactory::resolveForEvents()?->name() ?? 'none (automatic bans are off)'));

        try {
            $this->line('  Bans in force     ' . $bans->activeCount());
        } catch (\Throwable) {
            $this->line('  Bans in force     unknown (the ban list cannot be read)');
        }

        if ($paused) {
            $this->warn('Enforcement is paused: requests are detected and recorded, and none is refused. Resume with: php artisan threat-detection:enforcement resume');
        }

        return 0;
    }

    private function pause(EnforcementState $state): int
    {
        $until = $this->moment('for');

        if ($until === false) {
            $this->error('--for takes a length (30m, 2h, 1d) or a future date.');

            return 1;
        }

        try {
            $state->pause($until === null ? null : max(1, (int) now()->diffInSeconds($until, true)));
        } catch (\Throwable $e) {
            $this->error('Could not pause: ' . $e->getMessage() . ' The pause is kept in the cache. Set THREAT_DETECTION_FIREWALL=monitor to stop refusing requests.');

            return 1;
        }

        $this->info($until === null
            ? 'Enforcement paused until you resume it. Detection and recording continue.'
            : 'Enforcement paused until ' . $until->toDateTimeString() . '. Detection and recording continue.');
        $this->line('Every server that shares this cache sees it at once. A server with its own cache is not affected.');

        return 0;
    }

    private function resume(EnforcementState $state): int
    {
        try {
            $state->resume();
        } catch (\Throwable $e) {
            $this->error('Could not resume: ' . $e->getMessage());

            return 1;
        }

        $this->info('Enforcement resumed.');

        return 0;
    }

    private function usage(): int
    {
        $this->error('The action is status, pause or resume.');

        return 1;
    }
}
