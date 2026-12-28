<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Exclusions must survive a cache that will not hand back objects.
 *
 * Laravel 13 ships `cache.serializable_classes` as false. The rules were cached
 * as stdClass, came back as __PHP_Incomplete_Class, and the first property read
 * threw: one false positive marked in the dashboard, and every attack after it
 * was served and not recorded.
 */
class ExclusionCacheTest extends FirewallTestCase
{
    /** @return array<string, array{0: bool|null}> */
    public static function serializableClasses(): array
    {
        return ['Laravel 13 default' => [false], 'Laravel 12 default' => [null]];
    }

    private function useAStoreThatSerializes(?bool $classes): void
    {
        config([
            'cache.serializable_classes' => $classes,
            'cache.stores.strict' => ['driver' => 'array', 'serialize' => true],
            'cache.default' => 'strict',
            'threat-detection.firewall.bans.enabled' => false,
        ]);
    }

    private function exclude(string $label, ?string $path): void
    {
        DB::table('threat_exclusion_rules')->insert(['pattern_label' => $label, 'path_pattern' => $path, 'is_active' => true, 'created_at' => now(), 'updated_at' => now()]);
    }

    #[Test]
    #[DataProvider('serializableClasses')]
    public function an_unrelated_exclusion_does_not_switch_detection_off(?bool $classes): void
    {
        $this->useAStoreThatSerializes($classes);
        $this->exclude('Something Else', 'nowhere');

        foreach (range(1, 3) as $ignored) {
            $this->attack()->assertForbidden();
        }

        $this->assertNotEmpty($this->rows());
    }

    #[Test]
    #[DataProvider('serializableClasses')]
    public function an_exclusion_still_applies_when_it_is_read_from_the_cache(?bool $classes): void
    {
        $this->useAStoreThatSerializes($classes);
        $this->exclude('SQL Injection UNION', 'p');

        $service = app(ExclusionRuleService::class);

        foreach (['written to', 'read from'] as $ignored) {
            $this->assertTrue($service->isExcluded('[middleware] SQL Injection UNION', 'http://localhost/p'));
            $this->assertFalse($service->isExcluded('[middleware] SQL Injection UNION', 'http://localhost/other'));
        }

        $this->assertContainsOnlyInstancesOf(\stdClass::class, $service->getActiveRules());
    }

    #[Test]
    public function something_unreadable_in_the_cache_is_ignored_and_the_database_asked(): void
    {
        $this->exclude('SQL Injection UNION', 'p');
        Cache::put('threat_detection:exclusion_rules:v2', [(object) ['pattern_label' => 'x'], 'nonsense'], 600);

        $this->assertSame(['SQL Injection UNION'], array_column(app(ExclusionRuleService::class)->getActiveRules(), 'pattern_label'));
    }
}
