<?php

namespace Dhanush167\ThreatDetection\Console\Commands;

use Dhanush167\ThreatDetection\Console\Commands\Concerns\ParsesDurations;
use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Rules\Rule;
use Illuminate\Console\Command;

class RulesCommand extends Command
{
    use ParsesDurations;

    protected $signature = 'threat-detection:rules
        {--id= : Show one rule in full, including its pattern}
        {--source= : builtin, file or custom}
        {--severity= : high, medium or low}
        {--search= : Only rules whose name contains this text}
        {--disabled : Only rules that are switched off or above the paranoia level}
        {--json : Print JSON instead of a table}';

    protected $description = 'List the detection rules, their ids, severity and paranoia level';

    public function handle(): int
    {
        $rules = (new PatternCatalogue)->rules();
        $id = $this->text('id');

        if ($id !== null) {
            return $this->show($rules->find((int) $id), $id);
        }

        $chosen = array_values(array_filter($rules->all(), fn (Rule $rule): bool => $this->wanted($rule)));

        if ($this->option('json')) {
            $this->line((string) json_encode(array_map(static fn (Rule $rule): array => $rule->toArray(), $chosen), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return 0;
        }

        if ($chosen === []) {
            $this->warn('No rule matches.');

            return 0;
        }

        $this->table(
            ['Id', 'Name', 'Severity', 'Paranoia', 'Category', 'Source', 'Active'],
            array_map(static fn (Rule $rule): array => [$rule->id, $rule->name, $rule->severity, $rule->paranoia, $rule->category ?? '-', $rule->source, $rule->enabled ? 'yes' : 'no'], $chosen)
        );

        $active = count(array_filter($chosen, static fn (Rule $rule): bool => $rule->enabled));
        $this->line(count($chosen) . " rule(s), {$active} active.");

        return 0;
    }

    private function wanted(Rule $rule): bool
    {
        if ($this->text('source') !== null && $rule->source !== $this->text('source')) {
            return false;
        }

        if ($this->text('severity') !== null && $rule->severity !== $this->text('severity')) {
            return false;
        }

        $search = $this->text('search');

        if ($search !== null && stripos($rule->name, $search) === false) {
            return false;
        }

        return !$this->option('disabled') || !$rule->enabled;
    }

    private function show(?Rule $rule, string $asked): int
    {
        if ($rule === null) {
            $this->error("There is no rule with id {$asked}.");

            return 1;
        }

        foreach ($rule->toArray() as $field => $value) {
            $this->line(sprintf('  %-10s %s', $field, is_array($value) ? implode(', ', $value) ?: '-' : (is_bool($value) ? ($value ? 'yes' : 'no') : ($value ?? '-'))));
        }

        return 0;
    }
}
