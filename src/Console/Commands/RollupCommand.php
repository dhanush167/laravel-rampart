<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Stats\StatsRollup;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;

class RollupCommand extends Command
{
    protected $signature = 'threat-detection:rollup {--if-ready : Do nothing, quietly, when there is no counter backend or no table (what the scheduler passes)}';

    protected $description = 'Write the minutes that have ended from the counters into threat_stats_minute (the scheduler runs this every minute)';

    public function handle(StatsRollup $rollup): int
    {
        $quiet = $this->option('if-ready') === true;

        if (CounterStoreFactory::resolve() === null) {
            if ($quiet) {
                return 0;
            }

            $this->error('There is no counter backend, so no traffic is being counted. Use Redis or Memcached, or enable APCu.');

            return 1;
        }

        if (!Schema::hasTable('threat_stats_minute')) {
            if ($quiet) {
                return 0;
            }

            $this->error('There is no threat_stats_minute table. Run: php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate');

            return 1;
        }

        $minutes = $rollup->run();
        $purged = $rollup->purge();

        $this->info("Rolled up {$minutes} minute(s)" . ($purged > 0 ? ", removed {$purged} old row(s)" : '') . '.');

        return 0;
    }
}
