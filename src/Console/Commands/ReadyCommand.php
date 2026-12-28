<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Firewall\Posture;
use Dhanush167\ThreatDetection\Firewall\Readiness;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Dhanush167\ThreatDetection\Stats\WatchMarks;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\Console\Formatter\OutputFormatter;

/**
 * "Can I turn blocking on?", answered from what monitor mode wrote down.
 *
 * Yes is a promise about real visitors, so it is only said when there is something
 * to base it on: the firewall was watching for the whole period, and nobody it
 * would have refused looks like a person using the site. Everything else is "not
 * yet", with what to do about it.
 *
 * @phpstan-import-type Doubt from Readiness
 */
class ReadyCommand extends Command
{
    /** More than this at once is a wall of text. The rest shows up when these are dealt with. */
    private const SHOWN = 10;

    protected $signature = 'threat-detection:ready
        {--days=7 : How many days of the log to look at}';

    protected $description = 'Is it safe to turn blocking on? Shows who would have been refused, and who of them may be a real visitor';

    public function handle(EnforcementState $state, WatchMarks $marks, Readiness $readiness): int
    {
        $days = filter_var($this->option('days'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 3650]]);

        if ($days === false) {
            $this->error('--days takes a whole number of days, 1 or more.');

            return 1;
        }

        if (($problem = $this->cannotTell($state, $days)) !== null) {
            $this->error($problem);

            return 1;
        }

        $since = now()->subDays($days);

        try {
            $watched = $marks->span();
            $report = $readiness->review($since);
        } catch (\Throwable $e) {
            $this->error('Could not read the log: ' . $this->plain($e->getMessage(), 300));

            return 1;
        }

        $blocking = $state->configured() === 'enforce' && !$state->isPaused();

        $this->newLine();
        $this->describe($state, $blocking, $watched, $days);
        $this->totals($report, $blocking, $days);

        if (!$blocking && $watched !== null && $watched['first']->gt($since) && $report['requests'] > 0) {
            $this->line('  Who was signed in is only known from ' . $this->when($watched['first']) . ' on.');
            $this->newLine();
        }

        $doubts = count($report['doubts']) + ($report['shared'] === [] ? 0 : 1);

        if ($doubts > 0) {
            $this->warn($doubts === 1 ? '  This may be a real visitor:' : '  These may be real visitors:');
            $this->newLine();
            $this->doubts($report['doubts'], $report['shared']);
        }

        return $this->verdict($state, $blocking, $doubts, $watched, $since, $days);
    }

    /** Why there is nothing to base an answer on, or null. */
    private function cannotTell(EnforcementState $state, int $days): ?string
    {
        if (!Posture::detectionEnabled()) {
            return 'Detection is switched off here, so nothing is being recorded. Check THREAT_DETECTION_ENABLED, and enabled_environments in the config.';
        }

        if ($state->configured() === 'off') {
            return 'The firewall is off, so nothing is being recorded. Set THREAT_DETECTION_FIREWALL=monitor, and run this again after a week.';
        }

        try {
            $table = (string) config('threat-detection.table_name', 'threat_logs');
            $ready = Schema::hasColumns($table, ['action_taken', 'request_id', 'rule_ids', 'anomaly_score']) && Schema::hasTable('threat_stats_minute');
        } catch (\Throwable $e) {
            return 'Could not read the database: ' . $this->plain($e->getMessage(), 300);
        }

        if (!$ready) {
            return 'A table or a column is missing. Run: php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate';
        }

        $kept = config('threat-detection.retention.enabled', false) ? ThreatDetectionServiceProvider::retentionDays() : null;

        return $kept !== null && $days > $kept ? "The log is only kept for {$kept} days (retention.days). Use --days={$kept} or less." : null;
    }

    /**
     * @param  array{first: Carbon, last: Carbon}|null  $watched
     */
    private function describe(EnforcementState $state, bool $blocking, ?array $watched, int $days): void
    {
        $only = array_filter((array) config('threat-detection.firewall.enforce_paths', []), 'is_string');

        $this->line('  Blocking now     ' . match (true) {
            $blocking => 'on',
            $state->configured() === 'enforce' => 'paused (attacks are recorded, nobody is refused)',
            $only !== [] => 'on for ' . $this->plain(implode(', ', $only)) . ', off everywhere else',
            default => 'off (attacks are recorded, nobody is refused)',
        });

        $this->line('  Watching since   ' . ($watched === null ? 'not known' : $this->when($watched['first']) . ' (' . $this->count((int) $watched['first']->diffInDays(now()), 'day') . ')'));

        // Counted only where there is a store to count in, so there may be none.
        $checked = app(TrafficReport::class)->window($days * 1440)['requests'] ?? 0;

        $this->line('  Looked at        the last ' . $this->count($days, 'day') . ($checked > 0 ? ', ' . number_format($checked) . ' requests' : ''));
        $this->newLine();
    }

    /**
     * @param  array{requests: int, refused: int, addresses: int, excused: int, reasons: array<string, array{requests: int, addresses: int, users: int}>}  $report
     */
    private function totals(array $report, bool $blocking, int $days): void
    {
        // Both, when it was turned on or paused in the meantime, or is on for a part of the site.
        $refused = $report['refused'];
        $watched = $report['requests'] - $refused;

        $this->line('  Blocking ' . match (true) {
            $report['requests'] === 0 => $blocking ? 'refused nobody' : 'would have refused nobody',
            $refused === 0 => 'would have refused ' . $this->count($watched, 'request'),
            $watched === 0 => 'refused ' . $this->count($refused, 'request'),
            default => 'refused ' . $this->count($refused, 'request') . ', and would have refused ' . number_format($watched) . ' more where or while it was off,',
        } . ($report['requests'] > 0 ? ' from ' . $this->count($report['addresses'], 'address', 'addresses') : '') . '.');

        if ($report['excused'] > 0) {
            $this->line('  ' . $this->count($report['excused'], 'more request') . ' would be let through now: you have excluded or exempted them since.');
        }

        $this->newLine();

        if ($report['requests'] === 0) {
            return;
        }

        $rows = [];

        foreach (array_slice($report['reasons'], 0, self::SHOWN, true) as $label => $reason) {
            $rows[] = [$this->plain($label, 60), $reason['requests'], $reason['addresses'], ...($blocking ? [] : [$reason['users']])];
        }

        $this->table(['Reason', 'Requests', 'Addresses', ...($blocking ? [] : ['Signed-in users'])], $rows);

        if (($more = count($report['reasons']) - self::SHOWN) > 0) {
            $this->line('  And ' . $this->count($more, 'more reason') . '.');
        }

        // Both are about how to read the numbers above, and neither can be seen from them.
        $this->line($blocking
            ? '  A refused request never gets as far as your login, so this cannot say who was signed in.'
            : '  The same thing from the same address is written down once in five minutes, so there may have been more.');
        $this->newLine();
    }

    /**
     * @param  array<int, Doubt>  $doubts
     * @param  array<string, array{why: string, requests: int}>  $shared
     */
    private function doubts(array $doubts, array $shared): void
    {
        $number = 0;

        if ($shared !== []) {
            $requests = array_sum(array_column($shared, 'requests'));
            $address = (string) array_key_first($shared);

            $this->line('  ' . ++$number . '. ' . $this->count($requests, 'request') . ' from ' . $this->plain($address, 45)
                . (count($shared) > 1 ? ' and ' . $this->count(count($shared) - 1, 'address', 'addresses') . ' like it' : ''));
            $this->line('     Not a visitor\'s own address: ' . $shared[$address]['why'] . '.');
            $this->line('     If it is a server of yours, add it to THREAT_DETECTION_WHITELISTED_IPS. If it is a proxy, every');
            $this->line('     visitor looks like it: php artisan threat-detection:doctor says how to put that right.');
            $this->newLine();
        }

        foreach (array_slice($doubts, 0, self::SHOWN) as $doubt) {
            $this->line('  ' . ++$number . '. ' . $this->plain($doubt['label']) . ' on ' . $this->page($doubt));

            foreach ($this->signs($doubt) as $sign) {
                $this->line("     {$sign}");
            }

            $this->line('     Last: ' . $this->plain(substr($doubt['at'], 0, 16)) . ' from ' . $this->plain($doubt['ip'], 45));

            foreach ($this->remedies($doubt) as $remedy) {
                $this->line("     {$remedy}");
            }

            $this->newLine();
        }

        if (($more = count($doubts) - self::SHOWN) > 0) {
            $this->line('  And ' . $this->count($more, 'more') . '. Deal with these first, then run this again.');
            $this->newLine();
        }
    }

    /**
     * @param  Doubt  $doubt
     */
    private function page(array $doubt): string
    {
        if ($doubt['page'] === null) {
            return 'a page that does not exist: /' . $this->plain($doubt['path']);
        }

        $page = '/' . ltrim($doubt['page'], '/');

        return $this->plain($page) . (str_contains($page, '{') ? ' (last: /' . $this->plain($doubt['path']) . ')' : '');
    }

    /**
     * What makes it look like real use.
     *
     * @param  Doubt  $doubt
     * @return array<int, string>
     */
    private function signs(array $doubt): array
    {
        $signs = [];

        if ($doubt['signed'] > 0) {
            $users = array_slice($doubt['users'], 0, 5);
            $signs[] = $this->count($doubt['signed'], 'request') . ' by ' . $this->count(count($doubt['users']), 'signed-in user')
                . ' (id ' . $this->plain(implode(', ', $users)) . (count($doubt['users']) > 5 ? ', ...' : '') . ')';
        }

        if ($doubt['marked'] > 0) {
            $signs[] = 'You marked ' . $this->count($doubt['marked'], 'request') . ' as a false positive, but it would still be refused';
        }

        if ($doubt['browsers'] > 0) {
            $signs[] = 'Sent with what looks like an ordinary browser, from ' . $this->count($doubt['browsers'], 'address', 'addresses');
        }

        if ($doubt['days'] > 0) {
            $signs[] = "The same address sent it on {$doubt['days']} different days, as an app or a payment service would";
        }

        if ($doubt['login'] > 0) {
            $signs[] = $this->count($doubt['login'], 'request') . ' to a page that people have to log in for';
        }

        return $signs;
    }

    /**
     * What to do if it is.
     *
     * @param  Doubt  $doubt
     * @return array<int, string>
     */
    private function remedies(array $doubt): array
    {
        $limits = array_filter($doubt['causes'], static fn (array $cause): bool => $cause['source'] === 'limits');
        $findings = array_filter($doubt['causes'], static fn (array $cause): bool => $cause['source'] !== 'limits');
        $remedies = [];

        if ($limits !== []) {
            $remedies[] = 'If that is normal use, the limit is too low for it: see docs/rate-limiting.md';
        }

        if ($findings === []) {
            return $remedies;
        }

        if ($doubt['only'] === null) {
            return [...$remedies, 'If that is normal use, press FP next to each of its rows in the dashboard. That lets it through on that page.'];
        }

        if (str_contains($doubt['only'], 'livewire')) {
            return [...$remedies, 'If that is normal use, name the field in safe_paths (see docs/tuning.md). Every Livewire form is', 'sent to this page, so do not exclude the rule here: that would switch it off for all of them.'];
        }

        $remedies[] = 'If that is normal use, let it through on that page:';
        $rules = (new PatternCatalogue)->rules();

        foreach ($findings as $cause) {
            $what = count($cause['rules']) === 1 && $rules->find($cause['rules'][0]) !== null
                ? '--rule=' . $cause['rules'][0]
                : '--label=' . escapeshellarg($cause['label']);

            $remedies[] = '  ' . OutputFormatter::escape('php artisan threat-detection:exclude ' . $what . ' --path=' . escapeshellarg($doubt['only']));
        }

        return $remedies;
    }

    /**
     * @param  array{first: Carbon, last: Carbon}|null  $watched
     */
    private function verdict(EnforcementState $state, bool $blocking, int $doubts, ?array $watched, Carbon $since, int $days): int
    {
        if ($watched === null || $watched['last']->lt($since)) {
            $this->warn('  ' . ($blocking ? 'CANNOT TELL' : 'NOT YET') . '. ' . ($watched === null
                ? 'There is no sign yet that the firewall is watching.'
                : 'The firewall has recorded nothing since ' . $this->when($watched['last']) . '.'));
            $this->line('  A quiet site looks like that, and so does a firewall that is not running. To find out which:');
            $this->line('    php artisan threat-detection:doctor');
            $this->line('  Then open your site with /?q=' . OutputFormatter::escape(Readiness::TEST) . ' after the address, and run this again.');

            return 1;
        }

        if ($doubts > 0) {
            $them = $doubts === 1 ? 'the one above' : "the {$doubts} above";

            $this->warn($blocking
                ? "  LOOK AT THIS. Blocking is on, and {$them} may be " . ($doubts === 1 ? 'a real visitor who is' : 'real visitors who are') . ' being refused.'
                : "  NOT YET. Look at {$them} first.");
            $this->line('  To see what was sent, ' . (config('threat-detection.dashboard.enabled') ? 'open the dashboard' : 'turn on the dashboard (THREAT_DETECTION_DASHBOARD=true)')
                . ' and search for the address.');
            $this->line($blocking
                ? '  To stop refusing anybody while you look: php artisan threat-detection:enforcement pause'
                : '  A real visitor? Let it through as shown, and run this again. Only attacks? Then you can turn blocking on.');

            if ($watched['first']->gt($since)) {
                $this->line('  ' . $this->tooSoon($watched['first'], $days));
            }

            return 1;
        }

        if ($blocking) {
            $this->info('  ALL GOOD. Blocking is on, and nobody it refused looks like a real visitor.');

            return 0;
        }

        if ($watched['first']->gt($since)) {
            $this->warn('  NOT YET. Nobody who would have been refused looks like a real visitor so far.');
            $this->line('  ' . $this->tooSoon($watched['first'], $days));

            return 1;
        }

        $this->info('  YES. It looks safe to turn blocking on: nobody who would have been refused looks like a real visitor.');
        $this->newLine();

        if ($state->configured() === 'enforce') {
            $this->line('  To turn it on again:  php artisan threat-detection:enforcement resume');
        } else {
            $this->line('  To turn it on, put this in .env:       THREAT_DETECTION_FIREWALL=enforce');
            $this->line('  and run:                               php artisan config:' . (app()->configurationIsCached() ? 'cache' : 'clear'));
        }

        $this->line('  If it ever refuses a real visitor:     php artisan threat-detection:enforcement pause');

        return 0;
    }

    private function tooSoon(Carbon $first, int $days): string
    {
        return 'It has not been watching for ' . $this->count($days, 'day') . ' yet. Run this again after ' . $this->when($first->copy()->addDays($days)) . '.';
    }

    /** A moment, in the application's own time zone. */
    private function when(Carbon $moment): string
    {
        return $moment->copy()->setTimezone((string) config('app.timezone', 'UTC'))->format('Y-m-d H:i');
    }

    private function count(int $number, string $one, ?string $many = null): string
    {
        return number_format($number) . ' ' . ($number === 1 ? $one : $many ?? $one . 's');
    }

    /** Text from the log or the config, made safe to print: whoever sent the request chose part of it. */
    private function plain(string $text, int $length = 80): string
    {
        return OutputFormatter::escape(mb_strimwidth((string) preg_replace('/\p{C}+/u', '?', mb_scrub($text)), 0, $length, '...'));
    }
}
