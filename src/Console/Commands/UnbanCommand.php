<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Console\Commands\Concerns\ParsesDurations;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;

class UnbanCommand extends Command
{
    use ParsesDurations;

    protected $signature = 'threat-detection:unban {address : The address or range exactly as the ban list shows it}';

    protected $description = 'Lift the bans on an address or range';

    public function handle(BanStore $bans): int
    {
        $address = $this->argText('address');

        if (!Schema::hasTable('threat_bans')) {
            $this->error('There is no threat_bans table, so there is nothing to lift.');

            return 1;
        }

        if (BanStore::normalise($address, true) === null) {
            $this->error("'{$address}' is not an IP address or CIDR range.");

            return 1;
        }

        $lifted = $bans->unban($address);

        if ($lifted === 0) {
            $this->warn("No active ban on {$address}. A range is lifted by the range it was banned as; threat-detection:bans lists them.");

            return 1;
        }

        $this->info("Lifted {$lifted} ban(s) on {$address}. Other servers see it within about 30 seconds.");

        return 0;
    }
}
