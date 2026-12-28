<?php

namespace Dhanush167\ThreatDetection\Tests;

use Dhanush167\ThreatDetection\Counters\ApcuSwitch;
use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Services\ActorSignalRecorder;
use Dhanush167\ThreatDetection\Services\ProbeDetectorService;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\ThreatDetectionServiceProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as OrchestraTestCase;

require_once __DIR__ . '/Support/apcu_switch.php';

abstract class TestCase extends OrchestraTestCase
{
    protected function getPackageProviders($app): array
    {
        return [ThreatDetectionServiceProvider::class];
    }

    /**
     * Most tests are about what the endpoints return, not about who may ask, so
     * both gates allow everyone. A test of the authorization itself sets this to
     * false and gets the package's real defaults.
     */
    protected bool $allowAllGates = true;

    /**
     * Pattern and probe-path caches live for the whole process, so one file's
     * config overrides would otherwise leak into the next.
     */
    protected function setUp(): void
    {
        ApcuSwitch::$on = false;

        parent::setUp();

        if ($this->allowAllGates) {
            Gate::define(AuthorizeThreatDetection::VIEW, fn (?Authenticatable $user = null) => true);
            Gate::define(AuthorizeThreatDetection::MANAGE, fn (?Authenticatable $user = null) => true);
        }

        ThreatDetectionService::flushCaches();
        ProbeDetectorService::flushCaches();
        ActorSignalRecorder::flushCaches();

        // No test may reach the network. threat-detection:enrich calls a
        // third-party geo API, and an unfaked test of it would hit that API
        // for real — slow, rate-limited, and leaking the IPs under test.
        // Any stray request now fails the test that made it.
        Http::preventStrayRequests();
    }

    protected function tearDown(): void
    {
        ThreatDetectionService::flushCaches();
        ProbeDetectorService::flushCaches();
        ActorSignalRecorder::flushCaches();

        parent::tearDown();
    }

    protected function getEnvironmentSetUp($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);

        $app['config']->set('threat-detection.enabled', true);
        $app['config']->set('threat-detection.enabled_environments', null);
        $app['config']->set('threat-detection.table_name', 'threat_logs');
        $app['config']->set('threat-detection.whitelisted_ips', []);
        $app['config']->set('threat-detection.dashboard.enabled', false);
        $app['config']->set('threat-detection.api.enabled', true);
        $app['config']->set('threat-detection.api.middleware', ['api']);
        // Tests change the rules constantly; the cache is tested on its own (RuleCacheTest).
        $app['config']->set('threat-detection.rules.cache', false);
    }

    protected function createExclusionRulesTable(): void
    {
        Schema::create('threat_exclusion_rules', function (Blueprint $table) {
            $table->id();
            $table->string('pattern_label');
            $table->string('path_pattern')->nullable();
            $table->string('source_context')->nullable();
            $table->unsignedBigInteger('created_from_threat_id')->nullable();
            $table->string('created_by_user_id', 64)->nullable();
            $table->text('reason')->nullable();
            $table->boolean('is_active')->default(true)->index();
            $table->timestamps();
        });
    }

    protected function createThreatLogsTable(): void
    {
        Schema::create(config('threat-detection.table_name', 'threat_logs'), function (Blueprint $table) {
            $table->id();
            $table->string('ip_address')->index();
            $table->text('url');
            $table->text('user_agent')->nullable();
            $table->text('type');
            $table->text('payload')->nullable();
            $table->string('threat_level')->default('medium')->index();
            $table->unsignedTinyInteger('confidence_score')->default(0)->index();
            $table->string('confidence_label', 20)->default('low');
            $table->boolean('is_false_positive')->default(false)->index();
            $table->string('action_taken')->default('logged');
            $table->string('user_id', 64)->nullable()->index();
            $table->string('country_code', 5)->nullable()->index();
            $table->string('country_name', 100)->nullable();
            $table->string('city', 100)->nullable();
            $table->string('isp', 255)->nullable();
            $table->string('cloud_provider', 50)->nullable()->index();
            $table->boolean('is_foreign')->default(false)->index();
            $table->boolean('is_cloud_ip')->default(false)->index();
            $table->timestamps();
        });
    }

    /**
     * The columns the rule engine added to the log table, by running the real
     * migration. The helpers above deliberately create the table as it was
     * before, so every test that does not call this runs against an install
     * that has not migrated yet, which the package must keep working on.
     */
    protected function addRuleColumns(): void
    {
        (require __DIR__ . '/../database/migrations/add_rule_columns_to_threat_logs_table.php.stub')->up();

        ThreatDetectionService::flushCaches();
    }

    /** The scoping columns and the audit table, by running the real migration. */
    protected function addExclusionScoping(): void
    {
        (require __DIR__ . '/../database/migrations/add_scoping_to_threat_exclusion_rules.php.stub')->up();
    }
}
