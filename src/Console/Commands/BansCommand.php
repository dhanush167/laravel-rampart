<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Carbon\CarbonInterface;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;

class BansCommand extends Command
{
    protected $signature = 'threat-detection:bans
        {--all : Include bans that have ended}
        {--json : Print JSON instead of a table}';

    protected $description = 'List the bans in force, with how long each has left and how many requests it has refused';

    public function handle(BanStore $bans): int
    {
        $rows = $bans->listing($this->option('all') === true);
        $counters = CounterStoreFactory::resolve();

        $table = array_map(function (\stdClass $row) use ($counters): array {
            $expires = $row->expires_at === null ? null : Carbon::parse($row->expires_at);
            $active = $expires === null || $expires->isFuture();

            return [
                'id' => $row->id,
                'address' => $row->address,
                'source' => $row->source,
                'state' => $active ? ($expires === null ? 'permanent' : 'for ' . $expires->diffForHumans(null, CarbonInterface::DIFF_ABSOLUTE)) : 'ended',
                'refused' => $active && $counters !== null ? $counters->get('ban-hits:' . $row->address) : null,
                'reason' => (string) $row->reason,
            ];
        }, $rows);

        if ($this->option('json') === true) {
            $this->line((string) json_encode($table, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return 0;
        }

        if ($table === []) {
            $this->line($this->option('all') === true ? 'No bans on record.' : 'No bans in force.');

            return 0;
        }

        $this->table(
            ['Id', 'Address', 'Source', 'State', 'Refused', 'Reason'],
            array_map(static fn (array $row): array => [$row['id'], $row['address'], $row['source'], $row['state'], $row['refused'] ?? '-', $row['reason']], $table)
        );

        return 0;
    }
}
