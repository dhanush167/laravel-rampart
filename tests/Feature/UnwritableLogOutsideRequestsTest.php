<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use PHPUnit\Framework\Attributes\Test;

/**
 * An unwritable log must not turn a completed operation into a failure.
 *
 * Deleting an exclusion rule logs an audit line after the delete; a throw
 * there answered 500 for a rule that was gone. And the provider warns about
 * an unusable retention period while booting the console, so with the log
 * unwritable too, every artisan command — the scheduler and the queue worker
 * among them — died at boot.
 */
class UnwritableLogOutsideRequestsTest extends TestCase
{
    private bool $retentionTypo = false;

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        if ($this->retentionTypo) {
            $app['config']->set('threat-detection.retention', ['enabled' => true, 'days' => 'ninety']);
        }

        // Every log call throws, as it does when Monolog cannot open its file.
        $app->instance('log', new class
        {
            public function __call(string $method, array $arguments): never
            {
                throw new \UnexpectedValueException('The stream or file "storage/logs/laravel.log" could not be opened in append mode');
            }
        });

        $app->make(Kernel::class);
    }

    #[Test]
    public function deleting_a_rule_reports_the_delete(): void
    {
        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();
        config(['cache.default' => 'array']);

        $id = DB::table('threat_exclusion_rules')->insertGetId([
            'pattern_label' => 'SQL Injection UNION', 'path_pattern' => 'search',
            'is_active' => true, 'created_at' => now(), 'updated_at' => now(),
        ]);

        $this->deleteJson("/api/threat-detection/exclusion-rules/{$id}")->assertStatus(200);

        $this->assertSame(0, DB::table('threat_exclusion_rules')->count());
    }

    /** Positive control: a gate that denies still denies. */
    #[Test]
    public function a_denying_gate_still_denies(): void
    {
        Gate::define(AuthorizeThreatDetection::MANAGE, fn (?Authenticatable $user = null) => false);
        config(['cache.default' => 'array']);

        $this->deleteJson('/api/threat-detection/exclusion-rules/1')->assertStatus(403);
    }

    #[Test]
    public function artisan_still_boots_with_a_retention_typo(): void
    {
        $this->retentionTypo = true;
        $this->refreshApplication();

        $this->assertSame(0, $this->app->make(Kernel::class)->call('list'));
    }
}
