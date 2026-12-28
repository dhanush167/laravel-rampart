<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The documentation is checked against the code it describes.
 *
 * The README this fork started from drifted in every direction at once: it
 * documented settings that had been removed, said an API was on that was off,
 * and linked to anchors that no longer existed, and nothing failed. These
 * checks make a setting, command or route that is added without being
 * documented, or documented after it is gone, fail the build.
 *
 * Plain PHPUnit, not the package TestCase: it reads files and boots nothing.
 *
 * The upstream changelog, the changelog and the upgrade guide are history and
 * migration notes, and legitimately mention things that no longer exist, so the
 * "is it real" checks cover the living documentation only.
 */
class DocumentationTest extends TestCase
{
    private const ROOT = __DIR__ . '/../..';

    /** @return array<int, string> the pages that describe the package as it is now */
    private static function livingDocs(): array
    {
        $files = array_merge(['README.md'], array_map(
            fn (string $path) => 'docs/' . basename($path),
            glob(self::ROOT . '/docs/*.md') ?: []
        ));

        return array_values(array_filter($files, fn (string $f) => $f !== 'docs/upstream-changelog.md'));
    }

    private static function read(string $relative): string
    {
        $path = self::ROOT . '/' . $relative;
        self::assertFileExists($path);

        return (string) file_get_contents($path);
    }

    private static function allLivingText(): string
    {
        return implode("\n", array_map(fn (string $f) => self::read($f), self::livingDocs()));
    }

    // ── settings ────────────────────────────────────────────────────────────

    /** @return array<int, string> */
    private static function envVariablesInConfig(): array
    {
        preg_match_all("/env\\('(THREAT_DETECTION_[A-Z0-9_]+)'/", self::read('config/threat-detection.php'), $m);

        return array_values(array_unique($m[1]));
    }

    #[Test]
    public function every_environment_variable_the_config_reads_is_documented(): void
    {
        $page = self::read('docs/configuration.md');

        foreach (self::envVariablesInConfig() as $variable) {
            $this->assertStringContainsString("`{$variable}`", $page, "{$variable} is read by the config but missing from docs/configuration.md");
        }
    }

    #[Test]
    public function no_page_documents_an_environment_variable_the_config_does_not_read(): void
    {
        preg_match_all('/THREAT_DETECTION_[A-Z0-9_]+/', self::allLivingText(), $m);
        $real = self::envVariablesInConfig();

        foreach (array_unique($m[0]) as $variable) {
            $this->assertContains($variable, $real, "{$variable} is documented but nothing reads it");
        }
    }

    #[Test]
    public function every_top_level_config_key_is_documented(): void
    {
        $config = require self::ROOT . '/config/threat-detection.php';
        $page = self::read('docs/configuration.md');

        foreach (array_keys($config) as $key) {
            $this->assertStringContainsString("`{$key}`", $page, "config key '{$key}' is missing from docs/configuration.md");
        }
    }

    /**
     * The default each variable has in the config, as the docs would write it.
     *
     * @return array<string, string>
     */
    private static function configDefaults(): array
    {
        $text = self::read('config/threat-detection.php');
        preg_match_all("/env\\('(THREAT_DETECTION_[A-Z0-9_]+)'(?:,\\s*([^)]*))?\\)/", $text, $m, PREG_SET_ORDER);

        $defaults = [];

        foreach ($m as $match) {
            $raw = trim($match[2] ?? '');

            $defaults[$match[1]] = match (true) {
                $raw === '' || $raw === 'null' || $raw === "''" => '*',
                default => trim($raw, "'\""),
            };
        }

        return $defaults;
    }

    #[Test]
    public function the_documented_defaults_match_the_config(): void
    {
        $page = self::read('docs/configuration.md');
        preg_match_all('/^\\| `(THREAT_DETECTION_[A-Z0-9_]+)` \\| (.+?) \\|/m', $page, $rows, PREG_SET_ORDER);

        $documented = [];

        foreach ($rows as $row) {
            $documented[$row[1]] = trim(str_replace('`', '', $row[2]));
        }

        foreach (self::configDefaults() as $variable => $default) {
            $this->assertArrayHasKey($variable, $documented, "{$variable} has no row in the environment table");

            if ($default === '*') {
                $this->assertStringStartsWith('*(', $documented[$variable], "{$variable} has no default, but is documented with one: {$documented[$variable]}");

                continue;
            }

            $this->assertSame($default, $documented[$variable], "{$variable} is documented with a different default than the config's");
        }
    }

    // ── commands ────────────────────────────────────────────────────────────

    /** @return array<int, string> */
    private static function commands(): array
    {
        $names = [];

        foreach (glob(self::ROOT . '/src/Console/Commands/*.php') ?: [] as $file) {
            if (preg_match("/\\\$signature = '(threat-detection:[a-z0-9-]+)/", (string) file_get_contents($file), $m)) {
                $names[] = $m[1];
            }
        }

        return $names;
    }

    #[Test]
    public function every_command_is_documented(): void
    {
        $this->assertNotEmpty(self::commands());
        $page = self::read('docs/operations.md');

        foreach (self::commands() as $command) {
            $this->assertStringContainsString("`{$command}`", $page, "{$command} is missing from docs/operations.md");
        }
    }

    #[Test]
    public function no_page_documents_a_command_that_does_not_exist(): void
    {
        preg_match_all('/threat-detection:[a-z0-9-]+/', self::allLivingText(), $m);

        foreach (array_unique($m[0]) as $command) {
            $this->assertContains($command, self::commands(), "{$command} is documented but not registered");
        }
    }

    // ── routes ──────────────────────────────────────────────────────────────

    #[Test]
    public function every_endpoint_is_documented(): void
    {
        $routes = self::read('routes/endpoints.php');
        preg_match_all("/Route::(get|post|delete)\\('([^']+)'/", $routes, $m, PREG_SET_ORDER);
        $this->assertGreaterThanOrEqual(16, count($m), 'the endpoint inventory could not be read');

        $page = self::read('docs/dashboard-and-api.md');

        foreach ($m as [, $verb, $path]) {
            $this->assertStringContainsString(
                '| ' . strtoupper($verb) . ' | `' . $path,
                $page,
                strtoupper($verb) . " {$path} is missing from the endpoint table in docs/dashboard-and-api.md"
            );
        }
    }

    // ── stale vocabulary ────────────────────────────────────────────────────

    /** @return array<string, array{0: string}> */
    public static function removedThings(): array
    {
        return [
            'the dashboard guard' => ['_DASHBOARD_GUARD'],
            'the API guard' => ['_API_GUARD'],
            'the write guard' => ['_WRITE_GUARD'],
            'the ai-guard integration' => ['laravel-ai-guard'],
            'the dashboard auth alias' => ['threat-dashboard-auth'],
            'Laravel 10' => ['Laravel 10'],
            'the upstream namespace' => ['JayAnta\\'],
            'the upstream package name in an install command' => ['composer require jayanta'],
        ];
    }

    #[Test]
    #[DataProvider('removedThings')]
    public function removed_features_are_not_described_as_current(string $needle): void
    {
        $this->assertStringNotContainsString($needle, self::allLivingText());
    }

    // ── links ───────────────────────────────────────────────────────────────

    /** @return array<int, string> */
    private static function linkedDocs(): array
    {
        return array_merge(self::livingDocs(), ['CONTRIBUTING.md', 'SECURITY.md', 'UPGRADING.md', 'CHANGELOG.md']);
    }

    /** @return array<string, array{0: string}> */
    public static function pages(): array
    {
        $cases = [];

        foreach (self::linkedDocs() as $page) {
            $cases[$page] = [$page];
        }

        return $cases;
    }

    #[Test]
    #[DataProvider('pages')]
    public function every_relative_link_and_anchor_resolves(string $page): void
    {
        $text = self::read($page);
        $text = (string) preg_replace('/```.*?```/s', '', $text);

        preg_match_all('/\\]\\(([^)\\s]+)\\)/', $text, $m);

        foreach (array_unique($m[1]) as $target) {
            if (preg_match('#^(https?:|mailto:)#', $target)) {
                continue;
            }

            [$file, $anchor] = array_pad(explode('#', $target, 2), 2, null);
            $resolved = $file === '' ? $page : self::normalise(dirname($page) . '/' . $file);

            $this->assertFileExists(self::ROOT . '/' . $resolved, "{$page} links to {$target}, which does not exist");

            if ($anchor !== null && str_ends_with($resolved, '.md')) {
                $this->assertContains(
                    $anchor,
                    self::anchorsIn($resolved),
                    "{$page} links to {$target}, but {$resolved} has no heading with that anchor"
                );
            }
        }
    }

    private static function normalise(string $path): string
    {
        $parts = [];

        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }

            $segment === '..' ? array_pop($parts) : $parts[] = $segment;
        }

        return implode('/', $parts);
    }

    /** @return array<int, string> the anchors GitHub generates for a file's headings */
    private static function anchorsIn(string $relative): array
    {
        $text = (string) preg_replace('/```.*?```/s', '', self::read($relative));
        preg_match_all('/^#{1,6}\\s+(.+?)\\s*$/m', $text, $m);

        return array_map(function (string $heading): string {
            $slug = strtolower(str_replace('`', '', $heading));
            $slug = (string) preg_replace('/[^a-z0-9 _-]/', '', $slug);

            return str_replace(' ', '-', $slug);
        }, $m[1]);
    }
}
