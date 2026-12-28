<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Console\Commands\Concerns\ParsesDurations;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Limits\AuthAbuse;
use Illuminate\Console\Command;

class UnlockCommand extends Command
{
    use ParsesDurations;

    protected $signature = 'threat-detection:unlock
        {--ip= : The address the lock is on}
        {--user= : The username that was being tried}';

    protected $description = 'Lift a failed-login lock, for a customer who has been locked out';

    public function handle(AuthAbuse $abuse): int
    {
        $ip = $this->text('ip');
        $user = $this->text('user');

        if ($ip === null && $user === null) {
            $this->error('Say whose lock to lift: --ip=<address>, --user=<username>, or both for one address trying one username.');

            return 1;
        }

        if ($ip !== null && filter_var($ip, FILTER_VALIDATE_IP) === false) {
            $this->error("'{$ip}' is not an IP address.");

            return 1;
        }

        if (CounterStoreFactory::resolveForEvents() === null) {
            $this->error('There is no counter backend, so no failed logins are being counted and none can be locked.');

            return 1;
        }

        $cleared = $abuse->unlock($ip, $user);

        // What each combination clears, said plainly, so that "nothing" is not a mystery.
        $what = match (true) {
            $ip !== null && $user !== null => "{$ip} trying {$user}",
            $ip !== null => "{$ip}, which covers locking its logins for trying too many usernames",
            default => "failures of {$user} from many addresses",
        };

        if ($cleared === 0) {
            $this->warn("Nothing was counted for {$what}: there was no lock to lift.");

            return 0;
        }

        $this->info("Lifted the lock on {$what} ({$cleared} counter(s) cleared). The next attempt starts clean.");

        return 0;
    }
}
