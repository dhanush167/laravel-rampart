<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Notifications\ThreatAlertSlack;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Yaml\Yaml;

/**
 * What the package claims to support, checked against what CI actually runs.
 *
 * composer.json accepts illuminate/* ^12|^13 across PHP ^8.4. That is a
 * promise to two Laravel majors, and the upstream project this was forked from
 * was bitten once by making such a promise without testing it: a fatal that
 * broke every Laravel 11+ install reached pull-request stage because its matrix
 * jumped from 10 to 12.
 */
class SupportMatrixTest extends TestCase
{
    /** @return array<string, mixed> */
    private function workflow(): array
    {
        $path = __DIR__ . '/../../.github/workflows/tests.yml';
        $this->assertFileExists($path);

        return Yaml::parseFile($path);
    }

    /**
     * Every (php, laravel) pair the matrix produces, including the include
     * entries and minus the exclude entries.
     *
     * @return array<int, array{php: string, laravel: string}>
     */
    private function matrixLegs(): array
    {
        $matrix = $this->workflow()['jobs']['test']['strategy']['matrix'];

        $legs = [];
        foreach ($matrix['php'] as $php) {
            foreach ($matrix['laravel'] as $laravel) {
                $legs[] = ['php' => (string) $php, 'laravel' => (string) $laravel];
            }
        }

        foreach ($matrix['exclude'] ?? [] as $exclude) {
            $legs = array_values(array_filter(
                $legs,
                fn ($leg) => !((string) $exclude['php'] === $leg['php'] && (string) $exclude['laravel'] === $leg['laravel'])
            ));
        }

        foreach ($matrix['include'] ?? [] as $include) {
            $legs[] = ['php' => (string) $include['php'], 'laravel' => (string) $include['laravel']];
        }

        return $legs;
    }

    /** The Laravel majors composer.json says it accepts. */
    private function claimedLaravelMajors(): array
    {
        $composer = json_decode(file_get_contents(__DIR__ . '/../../composer.json'), true);

        preg_match_all('/\^(\d+)\.0/', $composer['require']['illuminate/support'], $found);

        return $found[1];
    }

    // ── the matrix covers what composer.json promises ──────────────────────

    #[Test]
    public function every_laravel_major_the_package_claims_is_actually_run_in_ci(): void
    {
        $tested = array_unique(array_map(
            fn ($leg) => explode('.', $leg['laravel'])[0],
            $this->matrixLegs()
        ));

        foreach ($this->claimedLaravelMajors() as $major) {
            $this->assertContains(
                $major,
                $tested,
                "composer.json accepts Laravel {$major} but no CI leg installs it — untested support is not support"
            );
        }
    }

    #[Test]
    public function every_php_version_the_package_claims_is_actually_run_in_ci(): void
    {
        $composer = json_decode(file_get_contents(__DIR__ . '/../../composer.json'), true);
        $this->assertSame('^8.4', $composer['require']['php'], 'the PHP constraint moved; update this test');

        $tested = array_unique(array_column($this->matrixLegs(), 'php'));

        foreach (['8.4'] as $version) {
            $this->assertContains($version, $tested, "PHP {$version} is inside ^8.4 but no CI leg runs it");
        }
    }

    /**
     * Only the Laravel majors that still receive security patches are claimed,
     * so every leg gates a merge. A leg that is allowed to fail reports success
     * while red, which is how a real failure was once missed in the project this
     * was forked from.
     */
    #[Test]
    public function the_package_claims_only_supported_laravel_majors_and_every_leg_gates_a_merge(): void
    {
        $this->assertSame(['12', '13'], $this->claimedLaravelMajors());

        $job = $this->workflow()['jobs']['test'];

        $this->assertArrayNotHasKey('continue-on-error', $job, 'a test leg is allowed to fail');
        $this->assertArrayNotHasKey('include', $job['strategy']['matrix'], 'an extra leg was added outside the matrix');
        $this->assertStringNotContainsString('policy.advisories.block false', file_get_contents(__DIR__ . '/../../.github/workflows/tests.yml'), 'advisory blocking was switched off');
    }

    /**
     * Every illuminate/* requirement must carry the same range, or one of them
     * quietly widens what the package says it supports.
     */
    #[Test]
    public function every_illuminate_requirement_has_the_same_constraint(): void
    {
        $composer = json_decode(file_get_contents(__DIR__ . '/../../composer.json'), true);

        $constraints = array_unique(array_filter(
            $composer['require'],
            fn ($package) => str_starts_with($package, 'illuminate/'),
            ARRAY_FILTER_USE_KEY
        ));

        $this->assertSame(['^12.0|^13.0'], array_values($constraints));
    }

    #[Test]
    public function ci_runs_on_every_branch_not_only_on_pull_requests(): void
    {
        // `on` is parsed by the YAML spec as the boolean true.
        $triggers = $this->workflow()[true] ?? $this->workflow()['on'];

        $this->assertContains('**', $triggers['push']['branches']);
    }

    /**
     * A test that needs a server skips itself where there is none, so one that no
     * job names is skipped everywhere and looks like a pass. Every file that asks
     * for a server has to be run by a job that switches that server on and fails
     * if the test skips.
     */
    #[Test]
    public function every_test_that_needs_a_database_server_is_run_against_one_in_ci(): void
    {
        $root = dirname(__DIR__, 2);
        $run = ['THREAT_DETECTION_MYSQL' => [], 'THREAT_DETECTION_PGSQL' => []];

        foreach ($this->workflow()['jobs'] as $job) {
            foreach ($job['steps'] as $step) {
                foreach (array_keys($run) as $switch) {
                    if (($step['env'][$switch] ?? null) !== '1') {
                        continue;
                    }

                    $this->assertStringContainsString('--fail-on-skipped', $step['run']);
                    preg_match_all('~tests/\S+~', $step['run'], $paths);

                    foreach ($paths[0] as $path) {
                        array_push($run[$switch], ...array_map(basename(...), glob("{$root}/{$path}") ?: []));
                    }
                }
            }
        }

        foreach ($run as $switch => $files) {
            $needing = array_filter(
                glob("{$root}/tests/*/*Test.php") ?: [],
                fn (string $file) => str_contains((string) file_get_contents($file), "env('{$switch}')")
            );

            $this->assertNotEmpty($needing);
            $this->assertSame([], array_values(array_diff(array_map(basename(...), $needing), $files)), "needs {$switch} and no CI job runs it");
        }
    }

    #[Test]
    public function static_analysis_and_style_run_somewhere_in_ci(): void
    {
        $steps = $this->workflow()['jobs']['quality']['steps'];
        $commands = implode("\n", array_column($steps, 'run'));

        $this->assertStringContainsString('pint --test', $commands);
        $this->assertStringContainsString('phpstan analyse', $commands);
    }

    #[Test]
    public function coverage_is_enforced_as_a_threshold_rather_than_merely_reported(): void
    {
        $steps = $this->workflow()['jobs']['coverage']['steps'];
        $commands = implode("\n", array_column($steps, 'run'));

        $this->assertStringContainsString('coverage-threshold.php', $commands);
        $this->assertFileExists(__DIR__ . '/../../.github/coverage-threshold.php');
    }

    // ── Slack alerts ───────────────────────────────────────────────────────

    /**
     * The alert is posted to the webhook as a plain request, whatever Laravel
     * major or optional package is installed: it needs only the HTTP client.
     */
    #[Test]
    public function the_alert_is_posted_to_the_webhook_with_the_url_defanged(): void
    {
        Http::fake(['*' => Http::response('ok', 200)]);

        ThreatAlertSlack::send('https://hooks.slack.example/services/T/B/X', $this->alertData());

        Http::assertSent(function ($request) {
            $body = $request->data();

            return $request->url() === 'https://hooks.slack.example/services/T/B/X'
                && $body['text'] === '@here *Threat Detected*'
                && $body['attachments'][0]['fields'][0]['value'] === '203.0.113.9'
                // Defanged so Slack cannot turn the attacking URL into a link.
                && str_contains($body['attachments'][0]['fields'][1]['value'], 'hxxp://')
                && str_contains($body['attachments'][0]['fields'][1]['value'], '[.]');
        });
    }

    /**
     * @return array<string, string>
     */
    private function alertData(): array
    {
        return [
            'ip_address' => '203.0.113.9',
            'url' => 'https://evil.example.com/attack?q=1',
            'type' => '[middleware] SQL Injection UNION',
            'threat_level' => 'high',
            'action_taken' => 'logged',
            'user_agent' => 'sqlmap/1.7.2',
        ];
    }

    // ── the documented support surface matches reality ─────────────────────

    /**
     * @return array<string, array{0: string}>
     */
    public static function suggestedPackages(): array
    {
        return [
            'guzzle' => ['guzzlehttp/guzzle'],
            'sanctum' => ['laravel/sanctum'],
        ];
    }

    /**
     * Each optional package is named in `suggest` rather than `require`, and
     * the package has to work without it. The Sanctum fallback and the guzzle
     * guard are tested elsewhere; this pins that they stay optional, because
     * promoting one to `require` silently would change what the package costs
     * to install.
     */
    #[Test]
    #[DataProvider('suggestedPackages')]
    public function an_optional_dependency_stays_out_of_require(string $package): void
    {
        $composer = json_decode(file_get_contents(__DIR__ . '/../../composer.json'), true);

        $this->assertArrayHasKey($package, $composer['suggest']);
        $this->assertArrayNotHasKey($package, $composer['require']);
    }

    #[Test]
    public function every_runtime_requirement_is_an_illuminate_package_or_php_itself(): void
    {
        $composer = json_decode(file_get_contents(__DIR__ . '/../../composer.json'), true);

        foreach (array_keys($composer['require']) as $requirement) {
            $this->assertTrue(
                $requirement === 'php' || str_starts_with($requirement, 'illuminate/'),
                "'{$requirement}' is a runtime dependency that is not part of Laravel itself"
            );
        }
    }
}
