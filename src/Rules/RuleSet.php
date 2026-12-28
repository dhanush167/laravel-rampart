<?php

namespace Dhanush167\ThreatDetection\Rules;

/**
 * Every rule that was loaded, in the order they are evaluated.
 *
 * Built once per process by RuleLoader. `all()` is everything, switched off or
 * not, which is what a listing wants; `active()` is what the scanner runs.
 */
final class RuleSet
{
    /** @var array<int, Rule> */
    private array $byId = [];

    /** @var array<string, array<int, Rule>> */
    private array $byName = [];

    /** @var array<int, Rule>|null */
    private ?array $active = null;

    /**
     * @param  array<int, Rule>  $rules
     */
    public function __construct(private readonly array $rules)
    {
        foreach ($rules as $rule) {
            $this->byId[$rule->id] = $rule;
            $this->byName[$rule->name][] = $rule;
        }
    }

    /** @return array<int, Rule> */
    public function all(): array
    {
        return $this->rules;
    }

    /** @return array<int, Rule> the rules the scanner runs: enabled, within the paranoia level */
    public function active(): array
    {
        return $this->active ??= array_values(array_filter($this->rules, static fn (Rule $rule): bool => $rule->enabled));
    }

    public function find(int $id): ?Rule
    {
        return $this->byId[$id] ?? null;
    }

    /**
     * Every rule that goes by a name. A label can stand for several patterns.
     *
     * @return array<int, Rule>
     */
    public function named(string $name): array
    {
        return $this->byName[$name] ?? [];
    }

    /**
     * @return array<int, int> the ids of the rules that go by a name
     */
    public function idsNamed(string $name): array
    {
        return array_map(static fn (Rule $rule): int => $rule->id, $this->named($name));
    }

    public function count(): int
    {
        return count($this->rules);
    }
}
