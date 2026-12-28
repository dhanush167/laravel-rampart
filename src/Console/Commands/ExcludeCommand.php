<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Console\Commands\Concerns\ParsesDurations;
use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Illuminate\Console\Command;

class ExcludeCommand extends Command
{
    use ParsesDurations;

    protected $signature = 'threat-detection:exclude
        {--rule= : The id of the rule to exclude (see threat-detection:rules)}
        {--label= : Exclude by label instead: every rule that shares it}
        {--path= : Only on paths matching this pattern (fnmatch, no leading slash)}
        {--route= : Only on the route with this name}
        {--expires= : Stop applying after this long (30m, 12h, 14d) or at this date}
        {--reason= : Why, for whoever reads the audit record}
        {--list : List the exclusions instead of creating one}';

    protected $description = 'Exclude a rule (or a label) from detection, optionally for one path, one route, or a limited time';

    public function handle(ExclusionRuleService $exclusions): int
    {
        if ($this->option('list')) {
            return $this->listExclusions($exclusions);
        }

        $rule = null;

        $asked = $this->text('rule');

        if ($asked !== null) {
            $rule = (new PatternCatalogue)->rules()->find((int) $asked);

            if ($rule === null) {
                $this->error("There is no rule with id {$asked}. Run threat-detection:rules to see them.");

                return 1;
            }
        } elseif ($this->text('label') === null) {
            $this->error('Name what to exclude: --rule=<id> or --label=<name>.');

            return 1;
        }

        $expires = $this->moment('expires');

        if ($expires === false) {
            $this->error('--expires takes a length (30m, 12h, 14d) or a date.');

            return 1;
        }

        if ($rule === null && $this->text('path') === null && $this->text('route') === null) {
            $this->warn('This excludes the label on EVERY path and route. Add --path or --route unless that is what you want.');
        }

        try {
            $created = $exclusions->createScoped(
                $rule !== null ? $rule->name : (string) $this->text('label'),
                $rule?->id,
                $this->text('path') !== null ? ltrim((string) $this->text('path'), '/') : null,
                $this->text('route'),
                $expires,
                $this->text('reason'),
                'cli',
            );
        } catch (\RuntimeException $e) {
            $this->error($e->getMessage());

            return 1;
        } catch (\Throwable $e) {
            $this->error('Could not create the exclusion: ' . $e->getMessage());

            return 1;
        }

        $this->info("Exclusion {$created->id} created for " . ($rule !== null ? "rule {$rule->id} ({$rule->name})" : "label '{$created->pattern_label}'") . '.');

        return 0;
    }

    private function listExclusions(ExclusionRuleService $exclusions): int
    {
        $rows = $exclusions->all();

        if ($rows === []) {
            $this->line('No exclusions.');

            return 0;
        }

        $this->table(
            ['Id', 'Label', 'Rule', 'Path', 'Route', 'Expires', 'Active'],
            array_map(static fn ($row): array => [
                $row->id,
                $row->pattern_label,
                $row->rule_id ?? '-',
                $row->path_pattern ?: '(all)',
                $row->route_name ?? '-',
                $row->expires_at ?? '-',
                $row->is_active ? 'yes' : 'no',
            ], $rows)
        );

        return 0;
    }
}
