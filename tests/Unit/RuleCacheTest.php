<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Rules\RuleCache;
use Dhanush167\ThreatDetection\Rules\RuleLoader;
use Dhanush167\ThreatDetection\Rules\RuleSet;
use Dhanush167\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

class RuleCacheTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();

        $this->directory = sys_get_temp_dir() . '/td-rule-cache-' . bin2hex(random_bytes(4));
        mkdir($this->directory);

        config(['threat-detection.rules.cache' => true, 'threat-detection.rules.cache_path' => $this->directory]);
        PatternCatalogue::flushCaches();
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            @unlink($file);
        }

        @rmdir($this->directory);
        PatternCatalogue::flushCaches();

        parent::tearDown();
    }

    /** @return array<int, string> */
    private function files(): array
    {
        return glob($this->directory . '/threat-detection-rules-*.php') ?: [];
    }

    private function load(?callable $build = null): RuleSet
    {
        return (new RuleCache)->load($build ?? fn (): RuleSet => (new RuleLoader(new PatternCatalogue))->load());
    }

    #[Test]
    public function the_rules_from_the_file_are_the_rules_that_were_built(): void
    {
        $built = $this->load();
        $this->assertCount(1, $this->files());

        $fromFile = $this->load(fn () => $this->fail('the rules were built again although the file was there'));

        $this->assertEquals(
            array_map(fn ($rule) => $rule->toArray(), $built->all()),
            array_map(fn ($rule) => $rule->toArray(), $fromFile->all())
        );
    }

    #[Test]
    public function a_change_to_the_configuration_is_a_new_file_and_the_old_one_goes(): void
    {
        $this->load();
        $before = $this->files();

        config(['threat-detection.custom_patterns' => ['/evil-thing/i' => 'My Rule'] + (array) config('threat-detection.custom_patterns')]);
        $rules = $this->load();

        $this->assertNotEquals($before, $this->files());
        $this->assertCount(1, $this->files(), 'the stale file was left behind');
        $this->assertContains('My Rule', array_map(fn ($rule) => $rule->name, $rules->all()), 'the change did not reach the rules');
    }

    #[Test]
    public function each_setting_that_changes_the_rules_changes_the_key(): void
    {
        $cache = new RuleCache;
        $keys = [$cache->key()];

        foreach ([
            ['threat-detection.rules.disabled' => [110001]],
            ['threat-detection.rules.paranoia_level' => 2],
            ['threat-detection.threat_levels' => ['high' => ['Anything']]],
            ['threat-detection.regional_packs.india' => true],
            ['threat-detection.llm_log_safety.detect_injection' => true],
        ] as $change) {
            config($change);
            $keys[] = $cache->key();
        }

        $this->assertCount(count($keys), array_unique($keys), 'a setting that changes the rules did not change the key');
    }

    #[Test]
    public function a_damaged_file_is_rebuilt_not_trusted(): void
    {
        $this->load();
        file_put_contents($this->files()[0], '<?php return [');

        $built = false;
        $this->load(function () use (&$built) {
            $built = true;

            return (new RuleLoader(new PatternCatalogue))->load();
        });

        $this->assertTrue($built);
    }

    #[Test]
    public function a_file_for_another_key_is_not_used(): void
    {
        $this->load();
        $path = $this->files()[0];
        file_put_contents($path, '<?php return ' . var_export(['key' => 'not-this-one', 'rules' => []], true) . ';');

        $this->assertNotEmpty($this->load()->all(), 'an empty rule set from a mismatched file was used');
    }

    #[Test]
    public function an_unwritable_or_missing_directory_or_a_switched_off_cache_builds_as_before(): void
    {
        foreach ([['threat-detection.rules.cache_path' => $this->directory . '/nope'], ['threat-detection.rules.cache' => false]] as $change) {
            config($change);

            $this->assertNotEmpty($this->load()->all());
        }

        $this->assertSame([], $this->files(), 'something was written while the cache was off or had nowhere to go');
    }

    #[Test]
    public function the_catalogue_uses_it(): void
    {
        (new PatternCatalogue)->rules();

        $this->assertCount(1, $this->files());
    }
}
