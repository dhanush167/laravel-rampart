<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Rules\Rule;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;

class RuleLoaderTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();

        $this->dir = sys_get_temp_dir() . '/td-rules-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            unlink($file);
        }

        rmdir($this->dir);

        parent::tearDown();
    }

    private function catalogue(): PatternCatalogue
    {
        PatternCatalogue::flushCaches();

        return new PatternCatalogue;
    }

    /** @param  array<int, array<string, mixed>>  $rules */
    private function ruleFile(string $name, array $rules): void
    {
        file_put_contents("{$this->dir}/{$name}.php", '<?php return ' . var_export($rules, true) . ';');
        config(['threat-detection.rules.paths' => [$this->dir]]);
    }

    // ── the built-in rules ────────────────────────────────────────────────

    #[Test]
    public function the_built_in_rules_load_with_unique_ids_and_valid_fields(): void
    {
        $rules = array_filter($this->catalogue()->rules()->all(), fn (Rule $rule) => $rule->isBuiltin());

        $this->assertCount(81, $rules);
        $this->assertCount(81, array_unique(array_map(fn (Rule $rule) => $rule->id, $rules)));

        foreach ($rules as $rule) {
            $this->assertContains($rule->severity, ['low', 'medium', 'high'], $rule->name);
            $this->assertGreaterThanOrEqual(1, $rule->paranoia);
            $this->assertLessThanOrEqual(4, $rule->paranoia);
            $this->assertArrayHasKey((string) $rule->category, $this->catalogue()->categoryKeywords(), $rule->name);
            $this->assertNotFalse(@preg_match($rule->pattern, ''), $rule->name);
        }
    }

    /**
     * An id is what exclusions and stored rows point at. If one is renumbered or
     * renamed they silently stop meaning what they meant; this is the test that
     * says so before it ships.
     */
    #[Test]
    public function built_in_rule_ids_and_names_are_permanent(): void
    {
        $issued = require __DIR__ . '/../Fixtures/rule-ids.php';
        $current = [];

        foreach ($this->catalogue()->rules()->all() as $rule) {
            if ($rule->isBuiltin()) {
                $current[$rule->id] = $rule->name;
            }
        }

        foreach ($issued as $id => $name) {
            $this->assertArrayHasKey($id, $current, "rule {$id} ('{$name}') was removed or renumbered; retire it with enabled => false instead");
            $this->assertSame($name, $current[$id], "rule {$id} was renamed");
        }

        $this->assertSame([], array_diff_key($current, $issued), 'a rule was added without adding its id to tests/Fixtures/rule-ids.php');
    }

    #[Test]
    public function a_built_in_rules_category_agrees_with_the_older_label_table(): void
    {
        $catalogue = $this->catalogue();
        $legacy = [];

        foreach ($catalogue->rules()->all() as $rule) {
            if ($rule->isBuiltin()) {
                $legacy[$rule->name] = $catalogue->legacyCategoryFor($rule->name);
                $this->assertSame($legacy[$rule->name], $rule->category, "{$rule->name} has two categories");
            }
        }
    }

    #[Test]
    public function the_view_of_built_in_patterns_is_unchanged(): void
    {
        $patterns = $this->catalogue()->getDefaultThreatPatterns();

        $this->assertCount(81, $patterns);
        $this->assertSame('SQL Injection UNION', $patterns['/\bunion\s+select\b/i']);
    }

    #[Test]
    public function a_user_threat_levels_keyword_still_overrides_a_built_in_rules_severity(): void
    {
        config(['threat-detection.threat_levels' => ['low' => ['SQL Injection UNION'], 'medium' => [], 'high' => []]]);

        $rule = $this->catalogue()->rules()->named('SQL Injection UNION')[0];

        $this->assertSame('low', $rule->severity, 'tuning that worked before stopped working');
    }

    // ── rules from the older config form ──────────────────────────────────

    #[Test]
    public function an_older_style_pattern_becomes_a_rule_with_a_stable_derived_id(): void
    {
        config(['threat-detection.custom_patterns' => ['/acme-\d{6}/' => 'Acme Ticket']]);

        $first = $this->catalogue()->rules()->named('Acme Ticket')[0];
        $second = $this->catalogue()->rules()->named('Acme Ticket')[0];

        $this->assertSame($first->id, $second->id);
        $this->assertGreaterThanOrEqual(8_000_000, $first->id);
        $this->assertLessThan(9_000_000, $first->id);
        $this->assertSame(Rule::CUSTOM, $first->source);
    }

    #[Test]
    public function an_older_style_patterns_options_still_apply(): void
    {
        config(['threat-detection.custom_patterns' => [
            '/acme-\d{6}/' => ['label' => 'Acme Ticket', 'level' => 'high', 'contexts' => ['body'], 'validator' => 'luhn'],
        ]]);

        $rule = $this->catalogue()->rules()->named('Acme Ticket')[0];

        $this->assertSame('high', $rule->severity);
        $this->assertSame(['body'], $rule->contexts);
        $this->assertSame('luhn', $rule->validator);
        $this->assertSame(1, $rule->paranoia, 'paranoia follows severity when it is not given');
    }

    #[Test]
    public function the_older_views_of_custom_patterns_are_unchanged(): void
    {
        config(['threat-detection.custom_patterns' => ['/acme-\d{6}/' => ['label' => 'Acme Ticket', 'level' => 'high']]]);

        $custom = $this->catalogue()->getValidatedCustomPatterns();

        $this->assertSame('Acme Ticket', $custom['/acme-\d{6}/']['label']);
        $this->assertSame('high', $custom['/acme-\d{6}/']['level']);
    }

    // ── rules written in the full form ────────────────────────────────────

    #[Test]
    public function rules_in_a_configured_directory_are_loaded_with_the_ids_they_name(): void
    {
        $this->ruleFile('mine', [[
            'id' => 5000001, 'name' => 'Internal Admin Probe', 'pattern' => '/\/internal-admin/i',
            'severity' => 'high', 'paranoia' => 2, 'contexts' => ['path'], 'tags' => ['internal'],
        ]]);

        $rule = $this->catalogue()->rules()->find(5000001);

        $this->assertNotNull($rule);
        $this->assertSame('Internal Admin Probe', $rule->name);
        $this->assertSame('high', $rule->severity);
        $this->assertSame(2, $rule->paranoia);
        $this->assertSame(['path'], $rule->contexts);
        $this->assertSame(['internal'], $rule->tags);
        $this->assertSame(Rule::FILE, $rule->source);
    }

    #[Test]
    public function a_rule_an_application_wrote_says_what_it_means_but_a_shipped_one_yields_to_threat_levels(): void
    {
        // 'Sleep' is a high keyword in the shipped threat_levels.
        $this->ruleFile('mine', [['id' => 5000002, 'name' => 'Sleep Probe', 'pattern' => '/zzz/', 'severity' => 'low']]);

        $this->assertSame('low', $this->catalogue()->rules()->find(5000002)->severity);
    }

    #[Test]
    public function a_rule_without_a_severity_takes_it_from_the_threat_levels_keywords(): void
    {
        $this->ruleFile('mine', [['id' => 5000003, 'name' => 'My SQL Injection Variant', 'pattern' => '/zzz/']]);

        $this->assertSame('high', $this->catalogue()->rules()->find(5000003)->severity);
    }

    #[Test]
    public function a_bad_definition_is_skipped_with_a_warning_and_the_rest_still_load(): void
    {
        Log::spy();

        $this->ruleFile('mixed', [
            ['id' => 5000010, 'name' => 'Good', 'pattern' => '/good/'],
            ['id' => 5000011, 'name' => 'Broken Regex', 'pattern' => '/(unclosed/'],
            ['name' => 'No Id', 'pattern' => '/noid/'],
            ['id' => 5000012, 'pattern' => '/noname/'],
            ['id' => 5000010, 'name' => 'Duplicate Id', 'pattern' => '/dup/'],
            ['id' => 5000013, 'name' => 'Also Good', 'pattern' => '/also/'],
        ]);

        $rules = $this->catalogue()->rules();

        $this->assertNotNull($rules->find(5000010));
        $this->assertSame('Good', $rules->find(5000010)->name, 'the first rule with an id keeps it');
        $this->assertNotNull($rules->find(5000013));
        $this->assertNull($rules->find(5000011));
        $this->assertNull($rules->find(5000012));
        $this->assertSame([], $rules->named('Duplicate Id'));

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'invalid custom pattern skipped'))->once();
        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'already in use'))->once();
        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'no integer id'))->once();
    }

    #[Test]
    public function a_mistaken_option_falls_back_instead_of_narrowing_the_rule(): void
    {
        Log::spy();

        $this->ruleFile('opts', [[
            'id' => 5000020, 'name' => 'Odd Options', 'pattern' => '/odd/',
            'severity' => 'catastrophic', 'contexts' => ['querry'], 'category' => 'nonsense', 'paranoia' => 9,
        ]]);

        $rule = $this->catalogue()->rules()->find(5000020);

        $this->assertNull($rule->contexts, 'a misspelt context must not narrow the rule');
        $this->assertNull($rule->category, 'an unknown category must not gate the rule behind keywords that do not exist');
        $this->assertContains($rule->severity, ['low', 'medium', 'high']);
        $this->assertGreaterThanOrEqual(1, $rule->paranoia);
        $this->assertLessThanOrEqual(4, $rule->paranoia);
        $this->assertTrue($rule->enabled);
    }

    #[Test]
    public function a_directory_that_does_not_exist_is_reported_and_does_not_stop_the_load(): void
    {
        Log::spy();
        config(['threat-detection.rules.paths' => ['/no/such/dir']]);

        $this->assertGreaterThan(70, $this->catalogue()->rules()->count());

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'does not exist'))->once();
    }

    // ── switching rules off ───────────────────────────────────────────────

    #[Test]
    public function a_rule_can_be_switched_off_by_id_or_by_name_and_stops_matching(): void
    {
        $id = $this->catalogue()->rules()->idsNamed('SQL Injection UNION')[0];

        $labels = fn () => array_column(app('threat-detection')->detectThreatPatterns("1' UNION SELECT x", 'm'), 0);

        $this->assertContains('SQL Injection UNION', $labels());

        config(['threat-detection.rules.disabled' => [$id]]);
        ThreatDetectionService::flushCaches();

        $this->assertFalse($this->catalogue()->rules()->find($id)->enabled);
        $this->assertNotContains('SQL Injection UNION', $labels(), 'a switched-off rule still matched');

        config(['threat-detection.rules.disabled' => ['SQL Injection UNION']]);
        $this->assertFalse($this->catalogue()->rules()->find($id)->enabled);
    }

    #[Test]
    public function rules_above_the_paranoia_level_do_not_run(): void
    {
        config(['threat-detection.rules.paranoia_level' => 1]);

        $rules = $this->catalogue()->rules();

        foreach ($rules->active() as $rule) {
            $this->assertLessThanOrEqual(1, $rule->paranoia, $rule->name);
        }

        $this->assertLessThan(count($rules->all()), count($rules->active()));
        $this->assertNotEmpty($rules->active());
    }

    #[Test]
    public function a_nonsense_paranoia_level_runs_everything(): void
    {
        config(['threat-detection.rules.paranoia_level' => 'strict']);

        $rules = $this->catalogue()->rules();

        $this->assertSame(count($rules->all()), count($rules->active()));
    }

    #[Test]
    public function a_switched_off_rule_is_still_listed_and_still_redacts(): void
    {
        config(['threat-detection.rules.disabled' => ['Password Exposure']]);

        $catalogue = $this->catalogue();

        $this->assertNotEmpty($catalogue->rules()->named('Password Exposure'));
        $this->assertFalse($catalogue->rules()->named('Password Exposure')[0]->enabled);
    }

    #[Test]
    public function matches_carry_the_id_of_the_rule_that_made_them(): void
    {
        $segments = ['path' => '/x', 'query' => json_encode(['q' => "1' UNION SELECT password FROM users--"]), 'body' => '', 'headers' => '', 'cookies' => '', 'referer' => '', 'params' => '', 'raw' => ''];

        $matches = app('threat-detection')->detectThreatPatternsWithContext($segments, 'm');
        $union = array_values(array_filter($matches, fn ($m) => $m['label'] === 'SQL Injection UNION'));

        $this->assertNotEmpty($union);
        $this->assertSame($this->catalogue()->rules()->idsNamed('SQL Injection UNION')[0], $union[0]['rule_id']);
    }

    #[Test]
    public function an_evasion_match_carries_its_id_too(): void
    {
        $segments = ['path' => '/x', 'query' => json_encode(['q' => 'a%2555b']), 'body' => '', 'headers' => '', 'cookies' => '', 'referer' => '', 'params' => '', 'raw' => ''];

        $matches = array_values(array_filter(
            app('threat-detection')->detectThreatPatternsWithContext($segments, 'm'),
            fn ($m) => $m['label'] === 'Double URL Encoding'
        ));

        $this->assertSame(900002, $matches[0]['rule_id']);
    }
}
