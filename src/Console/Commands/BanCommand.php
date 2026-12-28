<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Console\Commands\Concerns\ParsesDurations;
use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;

class BanCommand extends Command
{
    use ParsesDurations;

    protected $signature = 'threat-detection:ban
        {address : An IPv4 address, an IPv6 address (banned as its /64) or a CIDR range}
        {--for= : How long: 30m, 12h, 14d, 2w, or a date}
        {--permanent : Ban with no end}
        {--reason= : Why, for whoever reads the list}';

    protected $description = 'Ban an address or range, so the firewall refuses it (in enforce mode)';

    public function handle(BanStore $bans, ThreatDetectionService $detector, ClientIpResolver $addresses): int
    {
        $address = $this->argText('address');
        $normal = BanStore::normalise($address);

        if ($normal === null) {
            $this->error("'{$address}' is not an IP address or CIDR range, or the range is too wide (the narrowest allowed is /8 for IPv4 and /32 for IPv6).");

            return 1;
        }

        // A ban with no end has to be asked for. Forgetting --for must not be
        // how somebody is locked out for ever.
        if ($this->option('permanent') === true && $this->text('for') !== null) {
            $this->error('Choose one: --for=<length> or --permanent.');

            return 1;
        }

        $until = $this->moment('for');

        if ($until === false) {
            $this->error('--for takes a length (30m, 12h, 14d, 2w) or a future date.');

            return 1;
        }

        if ($until === null && $this->option('permanent') !== true) {
            $this->error('Say how long: --for=24h, or --permanent.');

            return 1;
        }

        if (!Schema::hasTable('threat_bans')) {
            $this->error('There is no threat_bans table. Run: php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate');

            return 1;
        }

        // Warnings, not refusals: the operator may know better, but a ban that
        // cannot work, or that would take out a proxy, should be said out loud.
        $plain = explode('/', $normal)[0];

        if ($detector->isWhitelisted($plain) || $detector->isBypassed($plain)) {
            $this->warn('That address is whitelisted or bypassed, so the firewall will go on serving it. The ban is recorded, but it will not take effect until it is removed from the whitelist.');
        }

        if ($addresses->isCloudflare($plain)) {
            $this->warn('That is a Cloudflare edge address. Banning it refuses every visitor that arrives through it.');
        } elseif (filter_var($plain, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            $this->warn('That is a private or reserved address. If a proxy in front of the application is not trusted, this may be your load balancer, and banning it refuses everyone.');
        }

        try {
            $ban = $bans->ban($normal, $until, (string) ($this->text('reason') ?? 'Banned by hand'), 'manual', [], null, 'cli');
        } catch (\Throwable $e) {
            $this->error('Could not ban: ' . $e->getMessage());

            return 1;
        }

        try {
            event(new IpBanned($ban));
        } catch (\Throwable) {
            // The ban is made; a listener's failure does not undo it.
        }

        $this->info("Banned {$ban->address} " . ($until === null ? 'with no end.' : 'until ' . $until->toDateTimeString() . '.'));
        $this->line('It is refused in enforce mode only (threat-detection:enforcement shows the mode), and other servers see it within about 30 seconds.');

        return 0;
    }
}
