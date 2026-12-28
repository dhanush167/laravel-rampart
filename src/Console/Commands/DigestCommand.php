<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Alerts\Alert;
use Dhanush167\ThreatDetection\Alerts\AlertDispatcher;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Illuminate\Console\Command;

class DigestCommand extends Command
{
    protected $signature = 'threat-detection:digest
        {--minutes= : How far back to summarise (default: alerts.digest.minutes)}
        {--force : Send even when nothing happened}';

    protected $description = 'Send a short summary of what the firewall saw to the alert channels';

    public function handle(TrafficReport $report, BanStore $bans, AlertDispatcher $dispatcher): int
    {
        if ($dispatcher->configuredChannels() === []) {
            $this->warn('No alert channel is configured (Slack webhook, alerts.webhook.url or alerts.mail.to), so there is nowhere to send it.');

            return 0;
        }

        if (!$report->available()) {
            $this->error('There is no threat_stats_minute table, so there is nothing to summarise. Run the migrations.');

            return 1;
        }

        $minutes = max(1, min(10080, (int) ($this->option('minutes') ?: config('threat-detection.alerts.digest.minutes', 60))));
        $window = $report->window($minutes);
        $suppressed = CounterStoreFactory::resolveForEvents()?->get('alerts-suppressed') ?? 0;
        $activeBans = $this->activeBans($bans);

        $events = $window['detected'] + $window['blocked'] + $window['banned'] + $window['limited'] + $window['would_block'];

        if ($events === 0 && $suppressed === 0 && !$this->option('force')) {
            $this->line('Nothing to report.');

            return 0;
        }

        $top = array_map(
            static fn (array $rule): string => "{$rule['name']} ({$rule['count']})",
            $report->topRules(max(1, (int) ceil($minutes / 60)), 5)
        );

        $fields = [
            'Requests' => (string) $window['requests'],
            'Detected' => (string) $window['detected'],
            'Refused' => (string) $window['blocked'],
            'Limited' => (string) $window['limited'],
            'Bans made' => (string) $window['banned'],
            'Would have refused (monitor)' => (string) $window['would_block'],
            'Active bans' => $activeBans === null ? 'unknown' : (string) $activeBans,
        ];

        if ($top !== []) {
            $fields['Most frequent rules'] = implode(', ', $top);
        }

        if ($suppressed > 0) {
            $fields['Alerts held back by the throttle'] = (string) $suppressed;
        }

        $dispatcher->dispatch(new Alert(
            'digest',
            'info',
            'Firewall summary: the last ' . ($minutes >= 60 && $minutes % 60 === 0 ? ($minutes / 60) . ' hour(s)' : "{$minutes} minute(s)"),
            "{$events} event(s) in the period.",
            $fields,
            'digest',
        ), true);

        $this->info('Digest sent.');

        return 0;
    }

    private function activeBans(BanStore $bans): ?int
    {
        try {
            return $bans->activeCount();
        } catch (\Throwable) {
            return null;
        }
    }
}
