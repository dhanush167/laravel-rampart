<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Services\RegionalPacks;
use Dhanush167\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/**
 * The catalogue keeps three tables that must agree: the patterns, the category
 * each label belongs to, and the keywords that decide whether a category's
 * regexes are worth running. They are edited by hand in different places, and a
 * disagreement fails silently: a label with no category runs on every request
 * (slow), a category with no keywords never runs (a detection quietly lost).
 * These tests make a disagreement fail the build instead.
 */
class PatternCatalogueTest extends TestCase
{
    private PatternCatalogue $catalogue;

    protected function setUp(): void
    {
        parent::setUp();

        $this->catalogue = new PatternCatalogue;
    }

    /** @return array<int, string> every label a pattern can carry out of the box */
    private function shippedLabels(): array
    {
        $config = require __DIR__ . '/../../config/threat-detection.php';

        $custom = array_map(
            fn ($entry) => is_array($entry) ? $entry['label'] : $entry,
            $config['custom_patterns']
        );

        config(['threat-detection.regional_packs.india' => true]);

        return array_values(array_unique([
            ...array_values($this->catalogue->getDefaultThreatPatterns()),
            ...$custom,
            ...RegionalPacks::labels(),
        ]));
    }

    #[Test]
    public function every_built_in_pattern_has_a_category(): void
    {
        $categories = $this->catalogue->labelCategories();

        $missing = array_values(array_filter(
            array_values($this->catalogue->getDefaultThreatPatterns()),
            fn (string $label) => !isset($categories[$label])
        ));

        $this->assertSame([], $missing, 'these patterns have no category, so they run on every request');
    }

    #[Test]
    public function every_pattern_the_config_ships_has_a_category(): void
    {
        $categories = $this->catalogue->labelCategories();

        $missing = array_values(array_filter($this->shippedLabels(), fn (string $label) => !isset($categories[$label])));

        $this->assertSame([], $missing);
    }

    #[Test]
    public function the_category_table_names_no_pattern_that_does_not_exist(): void
    {
        $orphans = array_values(array_diff(array_keys($this->catalogue->labelCategories()), $this->shippedLabels()));

        $this->assertSame([], $orphans, 'a renamed or removed pattern left its category entry behind');
    }

    #[Test]
    public function every_category_in_use_has_keywords_and_every_keyword_list_is_in_use(): void
    {
        $used = array_values(array_unique($this->catalogue->labelCategories()));
        $declared = array_keys($this->catalogue->categoryKeywords());

        $this->assertSame([], array_values(array_diff($used, $declared)), 'a category with no keywords never runs');
        $this->assertSame([], array_values(array_diff($declared, $used)), 'keywords for a category nothing belongs to');
    }

    /**
     * Keywords are looked for in the lowercased payload. One written with a
     * capital could never match, and its whole category would be skipped.
     */
    #[Test]
    public function every_keyword_is_lowercase_and_non_empty(): void
    {
        $bad = [];

        foreach ($this->catalogue->categoryKeywords() as $category => $keywords) {
            $this->assertNotEmpty($keywords, "{$category} has no keywords");

            foreach ($keywords as $keyword) {
                if ($keyword === '' || $keyword !== strtolower($keyword)) {
                    $bad[] = "{$category}: '{$keyword}'";
                }
            }
        }

        $this->assertSame([], $bad);
    }

    #[Test]
    public function every_label_resolves_to_a_severity_the_rest_of_the_package_understands(): void
    {
        foreach ($this->shippedLabels() as $label) {
            $this->assertContains($this->catalogue->getThreatLevelByType($label), ['low', 'medium', 'high'], $label);
        }
    }

    #[Test]
    public function a_label_with_no_category_is_always_run_because_its_shape_is_not_a_keyword(): void
    {
        $this->assertTrue($this->catalogue->isPatternRelevant('A Pattern The Operator Wrote', []));
        $this->assertFalse($this->catalogue->isPatternRelevant('SQL Injection UNION', []));
        $this->assertTrue($this->catalogue->isPatternRelevant('SQL Injection UNION', ['sql' => true]));
    }
}
