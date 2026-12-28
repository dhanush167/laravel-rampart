<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Events\ThreatDetected;
use Dhanush167\ThreatDetection\Facades\ThreatDetection;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Rules\Decision;
use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * The rule engine as a request meets it: what is stored, what is scored, and
 * what happens on a table that has not been migrated.
 */
class RuleEngineEndToEndTest extends TestCase
{
    private const UNION = "1' UNION SELECT password FROM users-- -";

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled_environments' => null,
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.ddos.threshold' => PHP_INT_MAX,
        ]);

        Route::middleware('threat-detect')->any('/p', fn () => 'ok');
        Cache::flush();
    }

    /** @return array<int, object> */
    private function rows(): array
    {
        return DB::table('threat_logs')->get()->all();
    }

    private function inspect(string $uri): Request
    {
        $request = Request::create($uri, 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.77']);
        app('threat-detection')->detectAndLogFromRequest($request);

        return $request;
    }

    // ── what is stored ────────────────────────────────────────────────────

    #[Test]
    public function a_row_records_the_rules_the_score_and_a_request_id(): void
    {
        $this->addRuleColumns();

        $this->call('GET', '/p?q=' . urlencode(self::UNION));

        $row = DB::table('threat_logs')->where('type', 'like', '%SQL Injection UNION%')->first();

        $this->assertNotNull($row);
        $expected = (new PatternCatalogue)->rules()->idsNamed('SQL Injection UNION');

        $this->assertNotEmpty(array_intersect(array_map('intval', explode(',', (string) $row->rule_ids)), $expected), 'the row does not say which rule made it');
        $this->assertGreaterThanOrEqual(5, (int) $row->anomaly_score);
        $this->assertSame(26, strlen((string) $row->request_id), 'a ULID');
    }

    #[Test]
    public function every_row_one_request_wrote_shares_its_request_id_and_score(): void
    {
        $this->addRuleColumns();

        $this->call('GET', '/p?q=' . urlencode(self::UNION . ' <script>alert(1)</script>'));

        $rows = $this->rows();

        $this->assertGreaterThan(1, count($rows));
        $this->assertCount(1, array_unique(array_map(fn ($r) => $r->request_id, $rows)));
        $this->assertCount(1, array_unique(array_map(fn ($r) => $r->anomaly_score, $rows)));
    }

    #[Test]
    public function different_requests_have_different_request_ids(): void
    {
        $this->addRuleColumns();

        $this->call('GET', '/p?q=' . urlencode(self::UNION));
        Cache::flush();
        $this->call('GET', '/p?q=' . urlencode(self::UNION));

        $ids = array_unique(array_map(fn ($r) => $r->request_id, $this->rows()));

        $this->assertCount(2, $ids);
    }

    #[Test]
    public function the_rule_ids_in_a_row_belong_to_that_rows_label(): void
    {
        $this->addRuleColumns();

        $this->call('GET', '/p?q=' . urlencode(self::UNION . ' <script>alert(1)</script>'));

        $catalogue = new PatternCatalogue;

        foreach ($this->rows() as $row) {
            $label = preg_replace('/^\[[^\]]+\]\s*/', '', $row->type);
            $expected = $catalogue->rules()->idsNamed($label);

            foreach (array_filter(explode(',', (string) $row->rule_ids)) as $id) {
                $this->assertContains((int) $id, $expected, "{$row->type} cites rule {$id}, which is not one of its rules");
            }
        }
    }

    #[Test]
    public function a_long_list_of_rule_ids_is_cut_between_ids_never_inside_one(): void
    {
        $join = new \ReflectionMethod(ThreatDetectionService::class, 'joinRuleIds');

        $ids = range(8_000_000, 8_000_100);
        $text = $join->invoke(app('threat-detection'), $ids);

        $this->assertLessThanOrEqual(255, strlen($text));

        foreach (explode(',', $text) as $id) {
            $this->assertSame(7, strlen($id), "'{$id}' was cut in half");
        }

        $this->assertNull($join->invoke(app('threat-detection'), []));
        $this->assertSame('110001', $join->invoke(app('threat-detection'), [110001]));
    }

    #[Test]
    public function a_finding_that_is_not_a_rule_still_has_an_id(): void
    {
        $this->addRuleColumns();

        // Probes are found for paths no route serves, which only the global
        // middleware sees, so it is called directly.
        app(ThreatDetectionMiddleware::class)->handle(
            Request::create('/.env', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.77']),
            fn () => new Response('x')
        );
        app()->terminate();

        $row = DB::table('threat_logs')->where('type', 'like', '[probe]%')->first();

        $this->assertNotNull($row);
        $this->assertSame('910030', $row->rule_ids);
    }

    #[Test]
    public function the_threat_detected_event_carries_the_new_fields(): void
    {
        $this->addRuleColumns();
        Event::fake([ThreatDetected::class]);

        $this->call('GET', '/p?q=' . urlencode(self::UNION));

        Event::assertDispatched(ThreatDetected::class, fn ($event) => isset($event->threatLog['rule_ids'], $event->threatLog['anomaly_score'], $event->threatLog['request_id']));
    }

    // ── an install that has not run the migration ─────────────────────────

    #[Test]
    public function an_unmigrated_table_still_records_every_detection(): void
    {
        // The default table in this class has none of the new columns.
        $this->call('GET', '/p?q=' . urlencode(self::UNION . ' <script>alert(1)</script>'));

        $rows = $this->rows();

        $this->assertGreaterThan(1, count($rows), 'upgrading the package before migrating must not discard detections');
        $this->assertObjectNotHasProperty('anomaly_score', $rows[0]);
    }

    #[Test]
    public function the_table_is_noticed_once_it_is_migrated(): void
    {
        $this->call('GET', '/p?q=' . urlencode(self::UNION));
        $this->assertObjectNotHasProperty('request_id', $this->rows()[0]);

        DB::table('threat_logs')->delete();
        Cache::flush();
        $this->addRuleColumns();

        $this->call('GET', '/p?q=' . urlencode(self::UNION));

        $this->assertNotEmpty($this->rows()[0]->request_id);
    }

    #[Test]
    public function the_migration_is_safe_to_run_twice_and_to_reverse(): void
    {
        $migration = require __DIR__ . '/../../database/migrations/add_rule_columns_to_threat_logs_table.php.stub';

        $migration->up();
        $migration->up();
        $this->assertTrue(Schema::hasColumns('threat_logs', ['rule_ids', 'anomaly_score', 'request_id']));

        $migration->down();
        $this->assertFalse(Schema::hasColumn('threat_logs', 'request_id'));
        $this->assertFalse(Schema::hasColumn('threat_logs', 'rule_ids'));
    }

    // ── the decision ──────────────────────────────────────────────────────

    #[Test]
    public function the_decision_is_available_after_inspection(): void
    {
        $request = $this->inspect('/p?q=' . urlencode(self::UNION));

        $decision = ThreatDetection::decisionFor($request);

        $this->assertInstanceOf(Decision::class, $decision);
        $this->assertGreaterThanOrEqual(5, $decision->score);
        $this->assertTrue($decision->exceedsThreshold());
        $this->assertContains(110001, $decision->ruleIds);
        $this->assertSame(26, strlen($decision->requestId));
    }

    #[Test]
    public function a_clean_request_has_no_decision(): void
    {
        $this->assertNull(ThreatDetection::decisionFor($this->inspect('/p?q=hello')));
    }

    #[Test]
    public function a_repeated_attack_scores_every_time_though_it_is_logged_once(): void
    {
        // The reason the decision is made before deduplication: the second
        // request writes no row, and must still be worth the same.
        $first = ThreatDetection::decisionFor($this->inspect('/p?q=' . urlencode(self::UNION)));
        $rowsAfterFirst = count($this->rows());

        $second = ThreatDetection::decisionFor($this->inspect('/p?q=' . urlencode(self::UNION)));

        $this->assertSame($rowsAfterFirst, count($this->rows()), 'the repeat was deduplicated, as before');
        $this->assertSame($first->score, $second->score);
        $this->assertTrue($second->exceedsThreshold());
        $this->assertNotSame($first->requestId, $second->requestId);
    }

    #[Test]
    public function the_decision_does_not_depend_on_the_logging_floor(): void
    {
        config(['threat-detection.min_confidence' => 100]);

        $request = $this->inspect('/p?q=' . urlencode(self::UNION));

        $this->assertSame([], $this->rows(), 'the floor still keeps the row out of the log');
        $this->assertTrue(ThreatDetection::decisionFor($request)->exceedsThreshold(), 'a request must not become harmless because the log is quiet');
    }

    #[Test]
    public function an_excluded_finding_does_not_count_against_the_request(): void
    {
        $this->addExclusionScoping();
        app(ExclusionRuleService::class)->createScoped('SQL Injection UNION', 110001);
        app(ExclusionRuleService::class)->createScoped('SQL SELECT Query');

        $request = $this->inspect('/p?q=' . urlencode(self::UNION));
        $decision = ThreatDetection::decisionFor($request);

        $labels = array_column($decision?->findings ?? [], 0);

        $this->assertNotContains('[middleware] SQL Injection UNION', $labels);
        $this->assertNotContains('[middleware] SQL SELECT Query', $labels);
    }

    #[Test]
    public function a_finding_on_an_api_route_that_the_filter_drops_does_not_count(): void
    {
        $request = $this->inspect('/api/p?u=' . urlencode('http://169.254.169.254/') . '&g=' . urlencode('{ __schema { x } }'));

        $labels = array_column(ThreatDetection::decisionFor($request)->findings ?? [], 0);

        $this->assertNotContains('[middleware] GraphQL Introspection', $labels, 'a finding the filter drops must not score');
        $this->assertNotEmpty(array_filter($labels, fn ($l) => str_contains($l, 'SSRF')), 'SSRF is exempt from the filter and does score');
    }

    #[Test]
    public function the_paranoia_level_changes_what_runs_and_so_what_is_found(): void
    {
        $everything = ThreatDetection::decisionFor($this->inspect('/p?q=' . urlencode('please select the best option from the list')));
        $this->assertNotNull($everything, 'at the default level the low-severity SELECT rule runs');

        config(['threat-detection.rules.paranoia_level' => 1]);
        ThreatDetectionService::flushCaches();

        $this->assertNull(ThreatDetection::decisionFor($this->inspect('/p?q=' . urlencode('please select the best option from the list'))));
    }
}
