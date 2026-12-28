<?php

namespace Dhanush167\ThreatDetection\Console\Commands\Concerns;

use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * What the commands that turn the threat log into a ban list have in common:
 * which IPs qualify, and the checks applied to them before they are written
 * into something another program will act on.
 *
 * The user needs a `$exportKind` property naming the output ("blocklist",
 * "fail2ban") for the messages.
 */
trait BuildsBlocklists
{
    /** A command option as text; one that is absent or not a scalar is ''. */
    private function optionText(string $name): string
    {
        $value = $this->option($name);

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * The IPs worth listing: one row per address with its hit count, newest
     * first, over the `--since` window.
     *
     * A row the operator marked as a false positive is their own statement that
     * it was not an attack, so it neither bans anyone nor counts toward
     * `--min-hits`. (Only where the column exists: an install that never ran the
     * migration can still export what it has.)
     *
     * @param  array<int, mixed>  $extraSelects
     */
    protected function blockableIps(array $extraSelects = []): Builder
    {
        $table = config('threat-detection.table_name', 'threat_logs');
        // A bare --since arrives as null; it falls back like any unreadable value.
        $cutoff = $this->parseSince($this->optionText('since'));
        $level = $this->optionText('level');

        $query = DB::table($table)
            ->select('ip_address', DB::raw('COUNT(*) as hits'), DB::raw('MAX(created_at) as last_seen'), ...$extraSelects)
            ->where('created_at', '>=', $cutoff)
            ->groupBy('ip_address')
            ->having(DB::raw('COUNT(*)'), '>=', (int) $this->optionText('min-hits'))
            ->orderByDesc('hits');

        if (Schema::hasColumn($table, 'is_false_positive')) {
            $query->where('is_false_positive', false);
        }

        if ($level) {
            $query->where('threat_level', $level);
        }

        return $query;
    }

    /**
     * The filters as one line, for a comment in the generated output.
     *
     * One line, whatever it was given: this ends up as a comment in a server
     * config or a script run as root, and `--since` and `--min-hits` need not
     * parse for rows to be exported, so a newline in either would end the
     * comment and put the rest on a line of its own.
     */
    protected function buildFilterDescription(): string
    {
        $parts = [];

        if ($this->optionText('level') !== '') {
            $parts[] = 'level=' . $this->optionText('level');
        }

        $parts[] = 'since=' . $this->optionText('since');
        $parts[] = 'min-hits=' . $this->optionText('min-hits');

        return (string) preg_replace('/[^\x20-\x7E]/', '?', implode(', ', $parts));
    }

    protected function parseSince(string $since): Carbon
    {
        if (preg_match('/^(\d+)h$/i', $since, $m)) {
            return now()->subHours((int) $m[1]);
        }
        if (preg_match('/^(\d+)d$/i', $since, $m)) {
            return now()->subDays((int) $m[1]);
        }
        if (preg_match('/^(\d+)w$/i', $since, $m)) {
            return now()->subWeeks((int) $m[1]);
        }

        return now()->subHours(24);
    }

    /**
     * Drop any row whose ip_address is not an address, immediately before it is
     * written into generated output.
     *
     * The output is read by nginx, Apache or a script run as root, and the value
     * is interpolated into each line unescaped, so a newline in this column
     * would become a new directive or a new command. Today the column is only
     * written from $request->ip(), which Symfony validates, but that is a
     * guarantee made in a dependency for one write path, and this is the last
     * place the value can be checked before it leaves as configuration.
     *
     * An address the operator whitelisted is never theirs to ban. Skipping is
     * announced, so a list that silently loses entries is not a surprise.
     *
     * @param  Collection<int, \stdClass>  $ips
     * @return Collection<int, \stdClass>
     */
    protected function withValidAddresses($ips)
    {
        $detector = app(ThreatDetectionService::class);

        return $ips->filter(function ($row) use ($detector) {
            if (filter_var((string) $row->ip_address, FILTER_VALIDATE_IP) !== false) {
                // An address the operator whitelisted is never theirs to ban.
                return !$detector->isWhitelisted((string) $row->ip_address);
            }

            Log::warning(
                "Threat detection: skipping a {$this->exportKind} row whose ip_address is not a valid IP. "
                . 'It was not written to the generated output. Value: '
                . var_export($row->ip_address, true)
            );

            return false;
        })->values();
    }

    /**
     * A comment naming the private or reserved addresses about to be
     * exported, or null when there are none.
     *
     * They are still exported: some installs mean to ban internal clients.
     * But the usual way one gets here is a proxy or load balancer that
     * TrustProxies does not know about, so every request appears to come from
     * it — and banning it blocks every client at once.
     *
     * @param  Collection<int, \stdClass>  $ips
     */
    protected function nonPublicWarning($ips): ?string
    {
        $nonPublic = $ips->pluck('ip_address')
            ->filter(fn ($ip) => filter_var((string) $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false)
            ->values();

        if ($nonPublic->isEmpty()) {
            return null;
        }

        $shown = $nonPublic->take(5)->implode(', ') . ($nonPublic->count() > 5 ? ', …' : '');

        return "WARNING: {$nonPublic->count()} private or reserved address(es) below ({$shown}). "
            . 'If one is your proxy or load balancer, banning it blocks every client: configure TrustProxies first.';
    }

    /**
     * @param  Collection<int, \stdClass>  $ips
     */
    protected function printNonPublicWarning($ips): void
    {
        if (($warning = $this->nonPublicWarning($ips)) !== null) {
            $this->line('# ' . $warning);
        }
    }

    /**
     * @param  Collection<int, \stdClass>  $ips
     */
    protected function outputPlain($ips, string $filters): void
    {
        $this->line('# Generated by dhanush167/laravel-rampart on ' . now()->toDateTimeString());
        $this->line('# Filters: ' . $filters);
        $this->line('# Total IPs: ' . $ips->count());
        $this->printNonPublicWarning($ips);

        foreach ($ips as $ip) {
            $this->line($ip->ip_address);
        }
    }
}
