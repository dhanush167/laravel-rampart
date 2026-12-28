<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;

class RulesCommandsTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();
    }

    // ── threat-detection:rules ────────────────────────────────────────────

    #[Test]
    public function the_rules_command_lists_every_rule(): void
    {
        $this->artisan('threat-detection:rules')
            ->expectsOutputToContain('SQL Injection UNION')
            ->assertExitCode(0);
    }

    #[Test]
    public function it_filters_by_search_severity_and_source(): void
    {
        $this->artisan('threat-detection:rules', ['--search' => 'XSS Script'])
            ->expectsOutputToContain('XSS Script Tag')
            ->doesntExpectOutputToContain('SQL Injection UNION')
            ->assertExitCode(0);

        $this->artisan('threat-detection:rules', ['--source' => 'builtin', '--severity' => 'low', '--search' => 'SELECT'])
            ->expectsOutputToContain('SQL SELECT Query')
            ->assertExitCode(0);

        $this->artisan('threat-detection:rules', ['--search' => 'no such rule anywhere'])
            ->expectsOutputToContain('No rule matches')
            ->assertExitCode(0);
    }

    #[Test]
    public function it_shows_one_rule_in_full_by_id(): void
    {
        $this->artisan('threat-detection:rules', ['--id' => 110001])
            ->expectsOutputToContain('pattern')
            ->assertExitCode(0);
    }

    #[Test]
    public function an_unknown_id_is_an_error(): void
    {
        $this->artisan('threat-detection:rules', ['--id' => 1])
            ->expectsOutputToContain('There is no rule with id 1')
            ->assertExitCode(1);
    }

    #[Test]
    public function it_can_print_json(): void
    {
        Artisan::call('threat-detection:rules', ['--json' => true, '--search' => 'XSS Script']);
        $decoded = json_decode(Artisan::output(), true);

        $this->assertIsArray($decoded);
        $this->assertSame('XSS Script Tag', $decoded[0]['name']);
        $this->assertSame('builtin', $decoded[0]['source']);
    }

    #[Test]
    public function it_lists_what_is_switched_off(): void
    {
        config(['threat-detection.rules.disabled' => ['XSS Script Tag']]);
        ThreatDetectionService::flushCaches();

        $this->artisan('threat-detection:rules', ['--disabled' => true])
            ->expectsOutputToContain('XSS Script Tag')
            ->doesntExpectOutputToContain('SQL Injection UNION')
            ->assertExitCode(0);
    }

    // ── threat-detection:exclude ──────────────────────────────────────────

    #[Test]
    public function it_excludes_a_rule_by_id_and_records_it(): void
    {
        $this->addExclusionScoping();

        $this->artisan('threat-detection:exclude', ['--rule' => 110001, '--path' => '/search/*', '--expires' => '14d', '--reason' => 'search box'])
            ->expectsOutputToContain('created for rule 110001')
            ->assertExitCode(0);

        $row = DB::table('threat_exclusion_rules')->first();

        $this->assertSame('SQL Injection UNION', $row->pattern_label);
        $this->assertSame(110001, (int) $row->rule_id);
        $this->assertSame('search/*', $row->path_pattern, 'the leading slash is dropped, as paths are matched without one');
        $this->assertTrue(Carbon::parse($row->expires_at)->between(now()->addDays(13), now()->addDays(15)));
        $this->assertSame('cli', DB::table('threat_exclusion_audit')->value('actor'));
    }

    #[Test]
    public function it_excludes_by_label_and_warns_when_that_is_everywhere(): void
    {
        $this->artisan('threat-detection:exclude', ['--label' => 'Some Label'])
            ->expectsOutputToContain('EVERY path and route')
            ->expectsOutputToContain("label 'Some Label'")
            ->assertExitCode(0);
    }

    #[Test]
    public function it_needs_something_to_exclude(): void
    {
        $this->artisan('threat-detection:exclude')->expectsOutputToContain('Name what to exclude')->assertExitCode(1);
    }

    #[Test]
    public function it_refuses_an_unknown_rule_id(): void
    {
        $this->artisan('threat-detection:exclude', ['--rule' => 1])->expectsOutputToContain('There is no rule with id 1')->assertExitCode(1);
        $this->assertSame(0, DB::table('threat_exclusion_rules')->count());
    }

    #[Test]
    public function it_refuses_an_expiry_it_cannot_read_or_that_is_already_past(): void
    {
        $this->artisan('threat-detection:exclude', ['--rule' => 110001, '--expires' => 'soonish'])->expectsOutputToContain('--expires takes')->assertExitCode(1);
        $this->artisan('threat-detection:exclude', ['--rule' => 110001, '--expires' => '2001-01-01'])->expectsOutputToContain('--expires takes')->assertExitCode(1);
        $this->assertSame(0, DB::table('threat_exclusion_rules')->count());
    }

    #[Test]
    public function it_accepts_each_length_unit_and_a_date(): void
    {
        $this->addExclusionScoping();

        foreach (['30m', '12h', '3d', '2w', now()->addMonth()->toDateString()] as $value) {
            $this->artisan('threat-detection:exclude', ['--rule' => 110001, '--expires' => $value])->assertExitCode(0);
        }

        $this->assertSame(5, DB::table('threat_exclusion_rules')->count());
    }

    #[Test]
    public function scoping_without_the_migration_says_to_run_it(): void
    {
        $this->artisan('threat-detection:exclude', ['--rule' => 110001])
            ->expectsOutputToContain('migrate')
            ->assertExitCode(1);

        $this->assertSame(0, DB::table('threat_exclusion_rules')->count(), 'nothing broader than asked for was created instead');
    }

    #[Test]
    public function it_lists_exclusions(): void
    {
        $this->artisan('threat-detection:exclude', ['--list' => true])->expectsOutputToContain('No exclusions')->assertExitCode(0);

        $this->addExclusionScoping();
        $this->artisan('threat-detection:exclude', ['--rule' => 110001, '--route' => 'orders.index'])->assertExitCode(0);

        $this->artisan('threat-detection:exclude', ['--list' => true])->expectsOutputToContain('orders.index')->assertExitCode(0);
    }

    // ── doctor ────────────────────────────────────────────────────────────

    #[Test]
    public function the_doctor_reports_missing_rule_columns_and_scoping(): void
    {
        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('has no rule_ids, anomaly_score, request_id column')
            ->assertExitCode(0);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Exclusions cannot be scoped')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_is_content_once_the_migrations_have_run(): void
    {
        $this->addRuleColumns();
        $this->addExclusionScoping();

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('rule ids, anomaly score and request id')
            ->assertExitCode(0);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('scoped by rule, route and expiry')
            ->doesntExpectOutputToContain('Exclusions cannot be scoped')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_counts_the_rules_and_flags_a_missing_rules_directory(): void
    {
        config(['threat-detection.rules.paths' => ['/no/such/rules'], 'threat-detection.rules.paranoia_level' => 1]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('rules loaded')
            ->assertExitCode(0);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('rules.paths names a directory that does not exist')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_new_migrations_are_part_of_the_published_set(): void
    {
        $provider = new class($this->app) extends ThreatDetectionServiceProvider
        {
            /** @return array<string, string> */
            public function map(): array
            {
                return $this->migrationsToPublish();
            }
        };

        $published = array_map('basename', array_keys($provider->map()));

        $this->assertContains('add_rule_columns_to_threat_logs_table.php.stub', $published);
        $this->assertContains('add_scoping_to_threat_exclusion_rules.php.stub', $published);
    }
}
