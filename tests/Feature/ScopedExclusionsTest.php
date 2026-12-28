<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

class ScopedExclusionsTest extends TestCase
{
    private const UNION = "1' UNION SELECT password FROM users-- -";

    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();
        $this->addExclusionScoping();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled_environments' => null,
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.ddos.threshold' => PHP_INT_MAX,
        ]);

        Route::middleware('threat-detect')->group(function () {
            Route::any('/orders', fn () => 'ok')->name('orders.index');
            Route::any('/invoices', fn () => 'ok')->name('invoices.index');
            Route::any('/unnamed', fn () => 'ok');
        });

        $this->dir = sys_get_temp_dir() . '/td-excl-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        Cache::flush();
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            unlink($file);
        }

        rmdir($this->dir);

        parent::tearDown();
    }

    private function exclusions(): ExclusionRuleService
    {
        return app(ExclusionRuleService::class);
    }

    private function hit(string $path): array
    {
        $this->call('GET', $path . '?q=' . urlencode(self::UNION));

        $types = DB::table('threat_logs')->pluck('type')->all();
        DB::table('threat_logs')->delete();
        Cache::flush();

        return $types;
    }

    private function has(array $types, string $label): bool
    {
        return in_array("[middleware] {$label}", $types, true);
    }

    #[Test]
    public function a_label_exclusion_still_works_as_it_always_did(): void
    {
        $this->assertTrue($this->has($this->hit('/orders'), 'SQL Injection UNION'));

        $this->exclusions()->createScoped('SQL Injection UNION');

        $this->assertFalse($this->has($this->hit('/orders'), 'SQL Injection UNION'));
    }

    #[Test]
    public function an_exclusion_made_before_the_migration_keeps_working_after_it(): void
    {
        DB::table('threat_exclusion_rules')->insert(['pattern_label' => 'SQL Injection UNION', 'path_pattern' => null, 'is_active' => true, 'created_at' => now(), 'updated_at' => now()]);

        $this->assertFalse($this->has($this->hit('/orders'), 'SQL Injection UNION'));
    }

    #[Test]
    public function a_rule_id_exclusion_covers_that_rule_and_not_the_others_that_share_its_label(): void
    {
        file_put_contents($this->dir . '/two.php', '<?php return ' . var_export([
            ['id' => 5000101, 'name' => 'Shared Label', 'pattern' => '/alpha-token/', 'severity' => 'high'],
            ['id' => 5000102, 'name' => 'Shared Label', 'pattern' => '/beta-token/', 'severity' => 'high'],
        ], true) . ';');
        config(['threat-detection.rules.paths' => [$this->dir]]);
        ThreatDetectionService::flushCaches();

        $this->exclusions()->createScoped('Shared Label', 5000101);

        $this->call('GET', '/orders?a=alpha-token');
        $this->assertSame([], DB::table('threat_logs')->pluck('type')->all(), 'the excluded rule still fired');

        $this->call('GET', '/orders?b=beta-token');
        $this->assertContains('[custom] Shared Label', DB::table('threat_logs')->pluck('type')->all(), 'its sibling was silenced too');
    }

    #[Test]
    public function an_exclusion_can_be_limited_to_a_path(): void
    {
        $this->exclusions()->createScoped('SQL Injection UNION', null, 'orders');

        $this->assertFalse($this->has($this->hit('/orders'), 'SQL Injection UNION'));
        $this->assertTrue($this->has($this->hit('/invoices'), 'SQL Injection UNION'));
    }

    #[Test]
    public function an_exclusion_can_be_limited_to_a_route_by_name(): void
    {
        $this->exclusions()->createScoped('SQL Injection UNION', null, null, 'orders.index');

        $this->assertFalse($this->has($this->hit('/orders'), 'SQL Injection UNION'), 'the named route should be excluded');
        $this->assertTrue($this->has($this->hit('/invoices'), 'SQL Injection UNION'), 'a different route must not be');
        $this->assertTrue($this->has($this->hit('/unnamed'), 'SQL Injection UNION'), 'a route with no name must not match');
    }

    #[Test]
    public function an_exclusion_expires_by_itself(): void
    {
        $this->exclusions()->createScoped('SQL Injection UNION', null, null, null, now()->addDays(2));

        $this->assertFalse($this->has($this->hit('/orders'), 'SQL Injection UNION'));

        $this->travel(3)->days();
        Cache::flush();

        $this->assertTrue($this->has($this->hit('/orders'), 'SQL Injection UNION'), 'an expired exclusion kept hiding the detection');
    }

    #[Test]
    public function an_unreadable_expiry_does_not_hide_a_detection_for_ever(): void
    {
        DB::table('threat_exclusion_rules')->insert(['pattern_label' => 'SQL Injection UNION', 'is_active' => true, 'expires_at' => 'not a date', 'created_at' => now(), 'updated_at' => now()]);

        $this->assertTrue($this->has($this->hit('/orders'), 'SQL Injection UNION'));
    }

    #[Test]
    public function an_inactive_exclusion_does_nothing(): void
    {
        $created = $this->exclusions()->createScoped('SQL Injection UNION');
        DB::table('threat_exclusion_rules')->where('id', $created->id)->update(['is_active' => false]);
        $this->exclusions()->clearCache();

        $this->assertTrue($this->has($this->hit('/orders'), 'SQL Injection UNION'));
    }

    // ── audit ─────────────────────────────────────────────────────────────

    #[Test]
    public function creating_and_deleting_an_exclusion_is_recorded(): void
    {
        $created = $this->exclusions()->createScoped('SQL Injection UNION', 110001, 'orders', 'orders.index', now()->addDay(), 'search box', 'cli');

        $this->exclusions()->delete((int) $created->id);

        $audit = DB::table('threat_exclusion_audit')->orderBy('id')->get();

        $this->assertSame(['created', 'deleted'], $audit->pluck('action')->all());
        $this->assertSame('cli', $audit[0]->actor);
        $this->assertSame(110001, (int) $audit[0]->rule_id);
        $this->assertSame('orders.index', $audit[0]->route_name);
        $this->assertSame('search box', $audit[0]->reason);
        $this->assertSame((int) $created->id, (int) $audit[1]->exclusion_id);
    }

    #[Test]
    public function an_exclusion_made_from_a_detection_is_audited_too(): void
    {
        DB::table('threat_logs')->insert(['ip_address' => '203.0.113.9', 'url' => 'http://x/orders?q=1', 'type' => '[middleware] SQL Injection UNION', 'threat_level' => 'high', 'created_at' => now(), 'updated_at' => now()]);

        $rule = $this->exclusions()->createFromThreat((int) DB::table('threat_logs')->value('id'), 7, 'looks fine');

        $this->assertNotNull($rule);
        $this->assertSame(['created'], DB::table('threat_exclusion_audit')->pluck('action')->all());
        $this->assertSame('7', DB::table('threat_exclusion_audit')->value('actor'));
    }

    #[Test]
    public function a_missing_audit_table_never_stops_an_exclusion(): void
    {
        Schema::drop('threat_exclusion_audit');

        $created = $this->exclusions()->createScoped('SQL Injection UNION');

        $this->assertNotNull($created);
        $this->assertTrue($this->exclusions()->delete((int) $created->id));
    }

    // ── an install that has not migrated ──────────────────────────────────

    #[Test]
    public function scoping_an_exclusion_without_the_migration_is_an_error_not_a_broader_exclusion(): void
    {
        Schema::dropIfExists('threat_exclusion_audit');
        Schema::drop('threat_exclusion_rules');
        $this->createExclusionRulesTable();

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('migrate');

        $this->exclusions()->createScoped('SQL Injection UNION', 110001);
    }

    #[Test]
    public function an_unscoped_exclusion_needs_no_migration(): void
    {
        Schema::dropIfExists('threat_exclusion_audit');
        Schema::drop('threat_exclusion_rules');
        $this->createExclusionRulesTable();

        $this->assertNotNull($this->exclusions()->createScoped('SQL Injection UNION', null, 'orders'));
    }

    #[Test]
    public function the_migration_is_safe_to_run_twice_and_to_reverse(): void
    {
        $migration = require __DIR__ . '/../../database/migrations/add_scoping_to_threat_exclusion_rules.php.stub';

        $migration->up();
        $migration->up();
        $this->assertTrue(Schema::hasColumns('threat_exclusion_rules', ['rule_id', 'route_name', 'expires_at']));

        $migration->down();
        $this->assertFalse(Schema::hasColumn('threat_exclusion_rules', 'rule_id'));
        $this->assertFalse(Schema::hasTable('threat_exclusion_audit'));
    }
}
