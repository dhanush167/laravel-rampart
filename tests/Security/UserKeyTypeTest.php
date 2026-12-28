<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Test;

/**
 * A signed-in user's key is not always an integer.
 *
 * Applications that use UUIDs or ULIDs (Laravel's HasUuids and HasUlids) give
 * Auth::id() a string. user_id was an unsigned integer column, and a strict
 * MySQL or PostgreSQL server refuses a string in one, so the insert failed.
 * Every detection in a request is written in one batch, so one signed-in UUID
 * user hitting one attack discarded all of that request's detections, and the
 * middleware swallowed the exception to stay passive: an empty dashboard,
 * indistinguishable from "no attacks". Marking a false positive as such a user
 * was a TypeError, because the rule-creation method took ?int.
 *
 * SQLite stores anything in any column, so only the schema assertion runs
 * there; the full-cycle tests need a strict server and run when
 * THREAT_DETECTION_MYSQL=1, like the other MySQL files in this directory.
 */
class UserKeyTypeTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config([
            'threat-detection.enabled' => true,
            'threat-detection.enabled_environments' => null,
            'threat-detection.detection_mode' => 'strict',
            'threat-detection.min_confidence' => 0,
            'threat-detection.skip_paths' => [],
            'threat-detection.only_paths' => [],
            'threat-detection.whitelisted_ips' => [],
            'threat-detection.api_route_filtering.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.queue.enabled' => false,
            'cache.default' => 'array',
        ]);

        $this->buildTables();

        Route::middleware('threat-detect')->get('/page', fn () => 'ok');
    }

    protected function tearDown(): void
    {
        Cache::flush();

        parent::tearDown();
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        if (env('THREAT_DETECTION_MYSQL') !== '1') {
            return;
        }

        $app['config']->set('database.default', 'mysql_scratch');
        $app['config']->set('database.connections.mysql_scratch', [
            'driver' => 'mysql',
            'host' => env('THREAT_DETECTION_MYSQL_HOST', '127.0.0.1'),
            'port' => env('THREAT_DETECTION_MYSQL_PORT', '3306'),
            'database' => env('THREAT_DETECTION_MYSQL_DATABASE', 'threat_detection_test'),
            'username' => env('THREAT_DETECTION_MYSQL_USERNAME', 'root'),
            'password' => env('THREAT_DETECTION_MYSQL_PASSWORD', ''),
            'charset' => 'utf8mb4',
            'collation' => 'utf8mb4_unicode_ci',
            'prefix' => '',
            'strict' => true,
            'engine' => null,
        ]);
    }

    /** The shipped migrations, not hand-built tables: the schema is what is under test. */
    private function buildTables(): void
    {
        foreach (['threat_exclusion_rules', 'threat_logs'] as $table) {
            Schema::dropIfExists($table);
        }

        foreach (['create_threat_logs_table', 'create_threat_exclusion_rules_table'] as $name) {
            (require __DIR__ . "/../../database/migrations/{$name}.php.stub")->up();
        }
    }

    private function strictServerOnly(): void
    {
        if (env('THREAT_DETECTION_MYSQL') !== '1') {
            $this->markTestSkipped('Set THREAT_DETECTION_MYSQL=1 and point the connection at a scratch database to run these.');
        }
    }

    #[Test]
    public function the_shipped_schema_can_hold_a_uuid_or_ulid_user_key(): void
    {
        foreach ([['threat_logs', 'user_id'], ['threat_exclusion_rules', 'created_by_user_id']] as [$table, $column]) {
            $type = strtolower((string) Schema::getColumnType($table, $column));

            $this->assertTrue(
                str_contains($type, 'char') || str_contains($type, 'text'),
                "{$table}.{$column} is '{$type}', which cannot hold a UUID or ULID"
            );
        }
    }

    #[Test]
    public function a_detection_by_a_user_with_a_uuid_key_is_stored_with_that_key(): void
    {
        $this->strictServerOnly();

        $user = new TestUser;
        $user->id = (string) Str::uuid();

        $this->actingAs($user)->get('/page?q=' . urlencode('<script>alert(1)</script>'))->assertOk();

        $row = DB::table('threat_logs')->where('type', 'like', '%XSS Script Tag')->first();

        $this->assertNotNull($row, 'the detection was lost');
        $this->assertSame($user->id, $row->user_id);
    }

    #[Test]
    public function a_detection_by_a_user_with_a_ulid_key_is_stored_with_that_key(): void
    {
        $this->strictServerOnly();

        $user = new TestUser;
        $user->id = (string) Str::ulid();

        $this->actingAs($user)->get('/page?q=' . urlencode('<script>alert(1)</script>'))->assertOk();

        $this->assertSame($user->id, DB::table('threat_logs')->where('type', 'like', '%XSS Script Tag')->value('user_id'));
    }

    /** The column is a fixed length; an identifier that does not fit must not cost the row. */
    #[Test]
    public function a_user_key_too_long_for_the_column_never_costs_the_detection(): void
    {
        $this->strictServerOnly();

        $user = new TestUser;
        $user->id = str_repeat('k', 200);

        $this->actingAs($user)->get('/page?q=' . urlencode('<script>alert(1)</script>'))->assertOk();

        $row = DB::table('threat_logs')->where('type', 'like', '%XSS Script Tag')->first();

        $this->assertNotNull($row, 'the detection was lost');
        $this->assertNull($row->user_id);
    }

    #[Test]
    public function an_integer_key_is_still_stored_as_before(): void
    {
        $user = new TestUser;
        $user->id = 42;

        $this->actingAs($user)->get('/page?q=' . urlencode('<script>alert(1)</script>'))->assertOk();

        $this->assertEquals(42, DB::table('threat_logs')->where('type', 'like', '%XSS Script Tag')->value('user_id'));
    }

    #[Test]
    public function marking_a_false_positive_as_a_user_with_a_uuid_key_records_who(): void
    {
        $this->strictServerOnly();

        $id = DB::table('threat_logs')->insertGetId([
            'ip_address' => '203.0.113.9',
            'url' => 'http://localhost/page?q=x',
            'type' => '[middleware] XSS Script Tag',
            'threat_level' => 'high',
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $user = new TestUser;
        $user->id = (string) Str::uuid();

        $rule = app(ExclusionRuleService::class)
            ->createFromThreat($id, $user->id);

        $this->assertNotNull($rule);
        $this->assertSame($user->id, $rule->created_by_user_id);
    }
}
