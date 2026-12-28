<?php

namespace Dhanush167\ThreatDetection\Rules;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Builds the RuleSet from the three places rules come from, in this order:
 *
 *  1. the rules shipped with the package (resources/rules/builtin.php);
 *  2. rule files the application adds (`rules.paths`, every *.php in each
 *     directory returns a list of rule definitions);
 *  3. the `custom_patterns` config, the regional packs and the prompt-injection
 *     pack, all in the older `regex => label` or `regex => [label, level, …]`
 *     form.
 *
 * Order matters and is kept: it is the order patterns have always been tried,
 * and when the severity cap has to drop matches of equal rank it keeps the
 * earlier ones.
 *
 * A definition that is wrong is skipped with a warning and never takes the rest
 * down; an *option* that is wrong (an unknown level, a misspelt context) falls
 * back to the default rather than narrowing the rule, because a mistake in
 * config must never quietly disable a detection.
 */
final class RuleLoader
{
    use LogsQuietly;

    /**
     * Where the ids of rules written in the older form start. They have no id
     * of their own, so one is derived from the regex: the same pattern gets the
     * same id on every request and on every server. Editing the regex changes
     * it. Give a rule an explicit `id` (the full form, in a rules.paths file) to
     * pin it.
     */
    private const DERIVED_ID_BASE = 8_000_000;

    private const DERIVED_ID_SPAN = 1_000_000;

    private const SEVERITIES = ['low', 'medium', 'high'];

    /** @var array<int, bool> */
    private array $taken = [];

    /** @var array<int, Rule> */
    private array $rules = [];

    /**
     * rules.disabled and rules.paranoia_level, read once per load. Read per rule,
     * they were two config lookups for each of about 150 rules, and the load
     * happens on every request under PHP-FPM or mod_php.
     *
     * @var array<int|string, true>
     */
    private array $disabled = [];

    private int $paranoiaLimit = 4;

    public function __construct(private readonly PatternCatalogue $catalogue) {}

    public function load(): RuleSet
    {
        $this->taken = [];
        $this->rules = [];
        $this->disabled = [];

        foreach ((array) config('threat-detection.rules.disabled', []) as $off) {
            if (is_int($off) || is_string($off)) {
                $this->disabled[$off] = true;
            }
        }

        $limit = filter_var(config('threat-detection.rules.paranoia_level', 4), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 4]]);
        $this->paranoiaLimit = $limit === false ? 4 : $limit;

        foreach (PatternCatalogue::builtinDefinitions() as $definition) {
            $this->add($definition, Rule::BUILTIN);
        }

        foreach ((array) config('threat-detection.rules.paths', []) as $directory) {
            foreach ($this->filesIn($directory) as $file) {
                foreach ($this->definitionsFrom($file) as $definition) {
                    $this->add($definition, Rule::FILE);
                }
            }
        }

        foreach ($this->catalogue->customPatternSource() as $regex => $entry) {
            $this->addLegacy((string) $regex, $entry);
        }

        return new RuleSet($this->rules);
    }

    /**
     * @return array<int, string>
     */
    private function filesIn(mixed $directory): array
    {
        if (!is_string($directory) || !is_dir($directory)) {
            self::logQuietly('warning', 'Threat detection: rules.paths names a directory that does not exist: ' . (is_string($directory) ? $directory : gettype($directory)));

            return [];
        }

        $files = glob(rtrim($directory, '/\\') . '/*.php') ?: [];
        sort($files);

        return $files;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function definitionsFrom(string $file): array
    {
        try {
            $definitions = require $file;
        } catch (\Throwable $e) {
            self::logQuietly('warning', "Threat detection: the rule file {$file} could not be loaded: " . $e->getMessage());

            return [];
        }

        return is_array($definitions) ? array_values(array_filter($definitions, 'is_array')) : [];
    }

    /**
     * A rule written in the full form.
     *
     * @param  array<string, mixed>  $definition
     */
    private function add(array $definition, string $source): void
    {
        $name = $definition['name'] ?? $definition['label'] ?? null;
        $pattern = $definition['pattern'] ?? null;
        $id = $definition['id'] ?? null;

        if (!is_string($name) || $name === '' || !is_string($pattern)) {
            self::logQuietly('warning', 'Threat detection: a rule without a name or a pattern was skipped.');

            return;
        }

        if (!is_int($id) || $id < 1) {
            self::logQuietly('warning', "Threat detection: the rule '{$name}' has no integer id, so it was skipped.");

            return;
        }

        if (isset($this->taken[$id])) {
            self::logQuietly('warning', "Threat detection: rule id {$id} ('{$name}') is already in use; the later rule was skipped.");

            return;
        }

        if (@preg_match($pattern, '') === false) {
            self::logQuietly('warning', "Threat detection: invalid custom pattern skipped: {$pattern}");

            return;
        }

        $explicit = $definition['severity'] ?? null;

        if ($explicit !== null && !in_array($explicit, self::SEVERITIES, true)) {
            self::logQuietly('warning', "Threat detection: rule {$id} ('{$name}') has unknown severity '" . (is_scalar($explicit) ? $explicit : gettype($explicit)) . "'; deriving from threat_levels keywords instead.");
            $explicit = null;
        }

        // Shipped rules yield to the application's own threat_levels keywords,
        // so tuning that worked before keeps working. A rule an application
        // wrote itself says what it means.
        $severity = $source === Rule::BUILTIN
            ? ($this->catalogue->levelFromKeywords($name) ?? $explicit ?? 'low')
            : ($explicit ?? $this->catalogue->levelFromKeywords($name) ?? 'low');

        $this->push($id, $name, $pattern, $severity, $definition['paranoia'] ?? null, $this->category($definition['category'] ?? null, $name, $id), $this->contexts($definition['contexts'] ?? null, $name), is_string($definition['validator'] ?? null) ? $definition['validator'] : null, $source, $definition);
    }

    /**
     * A pattern written the way custom_patterns has always taken it.
     */
    private function addLegacy(string $regex, mixed $entry): void
    {
        if (@preg_match($regex, '') === false) {
            self::logQuietly('warning', "Threat detection: invalid custom pattern skipped: {$regex}");

            return;
        }

        if (is_string($entry)) {
            $entry = ['label' => $entry];
        }

        if (!is_array($entry) || !is_string($entry['label'] ?? null) || $entry['label'] === '') {
            self::logQuietly('warning', "Threat detection: custom pattern without a label skipped: {$regex}");

            return;
        }

        $name = $entry['label'];
        $level = $entry['level'] ?? null;

        if ($level !== null && !in_array($level, self::SEVERITIES, true)) {
            self::logQuietly('warning', "Threat detection: custom pattern '{$name}' has unknown level '" . (is_scalar($level) ? $level : gettype($level)) . "'; deriving from threat_levels keywords instead.");
            $level = null;
        }

        $id = is_int($entry['id'] ?? null) && $entry['id'] > 0 ? $entry['id'] : $this->derivedId($regex);

        if (isset($this->taken[$id])) {
            // A hash collision with another rule, or an explicit id already in
            // use. Take the next free one rather than lose the rule.
            $id = $this->derivedId($regex . '#' . $id);
        }

        $this->push(
            $id,
            $name,
            $regex,
            $level ?? $this->catalogue->levelFromKeywords($name) ?? 'low',
            $entry['paranoia'] ?? null,
            // The category a label had before rules had categories of their own.
            $this->catalogue->legacyCategoryFor($name),
            $this->contexts($entry['contexts'] ?? null, $name),
            is_string($entry['validator'] ?? null) ? $entry['validator'] : null,
            Rule::CUSTOM,
            $entry
        );
    }

    /**
     * @param  array<int, string>|null  $contexts
     * @param  array<string, mixed>  $definition
     */
    private function push(int $id, string $name, string $pattern, string $severity, mixed $paranoia, ?string $category, ?array $contexts, ?string $validator, string $source, array $definition): void
    {
        $this->taken[$id] = true;

        $level = is_int($paranoia) && $paranoia >= 1 && $paranoia <= 4
            ? $paranoia
            : ['high' => 1, 'medium' => 2, 'low' => 3][$severity];

        $tags = is_array($definition['tags'] ?? null) ? array_values(array_filter($definition['tags'], 'is_string')) : [];

        $this->rules[] = new Rule($id, $name, $pattern, $severity, $level, $category, $contexts, $validator, $source, $this->isEnabled($id, $name, $level, $definition), $tags);
    }

    /**
     * Switched off by `rules.disabled` (an id or a name), by `enabled => false`
     * on the definition, or by sitting above `rules.paranoia_level`.
     *
     * @param  array<string, mixed>  $definition
     */
    private function isEnabled(int $id, string $name, int $paranoia, array $definition): bool
    {
        if (($definition['enabled'] ?? true) === false) {
            return false;
        }

        // An id may be written as a number or a string; PHP keys "110001" and 110001 alike.
        if (isset($this->disabled[$id]) || isset($this->disabled[$name])) {
            return false;
        }

        return $paranoia <= $this->paranoiaLimit;
    }

    private function derivedId(string $regex): int
    {
        $id = self::DERIVED_ID_BASE + (crc32($regex) % self::DERIVED_ID_SPAN);

        while (isset($this->taken[$id])) {
            $id++;
        }

        return $id;
    }

    private function category(mixed $category, string $name, int $id): ?string
    {
        if ($category === null) {
            return null;
        }

        if (is_string($category) && array_key_exists($category, $this->catalogue->categoryKeywords())) {
            return $category;
        }

        // An unknown category would gate the rule behind keywords that do not
        // exist, and it would never run. Run it always instead.
        self::logQuietly('warning', "Threat detection: rule {$id} ('{$name}') names an unknown category; it will run on every request. Known: " . implode(', ', array_keys($this->catalogue->categoryKeywords())) . '.');

        return null;
    }

    /**
     * @return array<int, string>|null
     */
    private function contexts(mixed $contexts, string $name): ?array
    {
        if (!is_array($contexts) || $contexts === []) {
            return null;
        }

        $known = array_values(array_intersect($contexts, PatternCatalogue::PATTERN_CONTEXTS));

        if ($unknown = array_diff($contexts, PatternCatalogue::PATTERN_CONTEXTS)) {
            self::logQuietly('warning', "Threat detection: custom pattern '{$name}' names unknown contexts (" . implode(', ', $unknown) . '); valid contexts are ' . implode('|', PatternCatalogue::PATTERN_CONTEXTS) . '.');
        }

        return $known === [] ? null : $known;
    }
}
