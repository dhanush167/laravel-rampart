<?php

namespace Dhanush167\ThreatDetection\Rules;

use Dhanush167\ThreatDetection\Services\RegionalPacks;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * The built rule set, kept as a PHP file that OPcache serves from memory.
 *
 * Under PHP-FPM or mod_php every request starts with nothing, so the rules were
 * built on every request: about 150 definitions read, checked and merged with the
 * configuration, which measured 1 to 3 ms per request on a real server. Loading
 * this file instead costs a hash of the configuration and about 150 small objects.
 *
 * It cannot go stale. The file is named after a hash of everything the build
 * reads (the shipped rules, the application's rule files, custom_patterns, the
 * packs that are on, threat_levels, rules.disabled, rules.paranoia_level and this
 * package's own code), so any change to any of them is a different file, and the
 * old one is removed when the new one is written. There is no command to clear.
 *
 * Anything that goes wrong (an unwritable directory, a damaged file) means the
 * rules are built as before. It is never the reason a request fails.
 */
final class RuleCache
{
    use LogsQuietly;

    /** Bumped when the shape of the file changes. */
    private const FORMAT = 1;

    private const PREFIX = 'threat-detection-rules-';

    /**
     * @param  callable(): RuleSet  $build
     */
    public function load(callable $build): RuleSet
    {
        $directory = $this->directory();

        if ($directory === null) {
            return $build();
        }

        try {
            $key = $this->key();
        } catch (\Throwable) {
            return $build();
        }

        $path = $directory . DIRECTORY_SEPARATOR . self::PREFIX . $key . '.php';
        $cached = $this->read($path, $key);

        if ($cached !== null) {
            return $cached;
        }

        $rules = $build();
        $this->write($directory, $path, $key, $rules);

        return $rules;
    }

    /** Where the file goes, or null when caching is off or there is nowhere to put it. */
    public function directory(): ?string
    {
        if (!filter_var(config('threat-detection.rules.cache', true), FILTER_VALIDATE_BOOLEAN)) {
            return null;
        }

        $configured = config('threat-detection.rules.cache_path');

        try {
            $directory = is_string($configured) && $configured !== '' ? $configured : storage_path('framework/cache');
        } catch (\Throwable) {
            return null;
        }

        return is_dir($directory) && is_writable($directory) ? rtrim($directory, '/\\') : null;
    }

    /** Everything the build reads, as one hash. */
    public function key(): string
    {
        $ruleFiles = [];

        foreach ((array) config('threat-detection.rules.paths', []) as $directory) {
            if (is_string($directory) && is_dir($directory)) {
                foreach (glob(rtrim($directory, '/\\') . '/*.php') ?: [] as $file) {
                    $ruleFiles[$file] = @filemtime($file);
                }
            }
        }

        $code = [];

        foreach (['/../../resources/rules/builtin.php', '/RuleLoader.php', '/Rule.php', '/../Detection/PatternCatalogue.php', '/../Services/RegionalPacks.php'] as $file) {
            $code[] = @filemtime(__DIR__ . $file);
        }

        return hash('xxh128', serialize([
            self::FORMAT,
            $code,
            $ruleFiles,
            config('threat-detection.custom_patterns'),
            RegionalPacks::enabled(),
            config('threat-detection.llm_log_safety.detect_injection'),
            config('threat-detection.llm_log_safety.patterns'),
            config('threat-detection.threat_levels'),
            config('threat-detection.rules.disabled'),
            config('threat-detection.rules.paranoia_level'),
        ]));
    }

    private function read(string $path, string $key): ?RuleSet
    {
        if (!is_file($path)) {
            return null;
        }

        try {
            $data = include $path;
        } catch (\Throwable) {
            return null;
        }

        if (!is_array($data) || ($data['key'] ?? null) !== $key || !is_array($data['rules'] ?? null)) {
            return null;
        }

        try {
            return new RuleSet(array_map(static fn (array $rule): Rule => new Rule(...$rule), $data['rules']));
        } catch (\Throwable) {
            return null;
        }
    }

    private function write(string $directory, string $path, string $key, RuleSet $rules): void
    {
        try {
            $export = var_export(['key' => $key, 'rules' => array_map(static fn (Rule $rule): array => $rule->toArray(), $rules->all())], true);
            $temporary = $path . '.' . bin2hex(random_bytes(4)) . '.tmp';

            if (@file_put_contents($temporary, "<?php\n\n// Built by laravel-rampart. Safe to delete; it is rebuilt.\n\nreturn {$export};\n") === false) {
                return;
            }

            // A rename is atomic, so another request never reads half a file.
            if (!@rename($temporary, $path)) {
                @unlink($temporary);

                return;
            }

            foreach (glob($directory . DIRECTORY_SEPARATOR . self::PREFIX . '*.php') ?: [] as $old) {
                if ($old !== $path) {
                    @unlink($old);
                }
            }
        } catch (\Throwable $e) {
            self::logQuietly('warning', 'Threat detection: the rule cache could not be written, so the rules are built on each request: ' . $e->getMessage());
        }
    }
}
