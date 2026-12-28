<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Yaml\Yaml;

/**
 * The gate the attack corpus needs on its other side: tests/Corpus/legitimate.
 *
 * Every case goes through FirewallMiddleware in enforce mode with the shipped
 * defaults, as the attack corpus does. A case must not be refused, ever, and
 * must not match any rule at all unless the case lists it under `allow` with a
 * reason. A rule change that starts matching ordinary traffic fails here.
 */
class LegitimateCorpusGateTest extends FirewallTestCase
{
    public const DIRECTORY = __DIR__ . '/../Corpus/legitimate';

    protected function setUp(): void
    {
        parent::setUp();

        $this->app->make(Kernel::class)->pushMiddleware(FirewallMiddleware::class);
        Route::any('/{any?}', fn () => 'ok')->where('any', '.*');
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function cases(): array
    {
        $cases = [];

        foreach (glob(self::DIRECTORY . '/*.yaml') ?: [] as $path) {
            foreach ((array) (Yaml::parseFile($path)['cases'] ?? []) as $case) {
                $cases[basename($path, '.yaml') . ": {$case['id']}"] = [$case];
            }
        }

        return $cases;
    }

    #[Test]
    #[DataProvider('cases')]
    public function ordinary_traffic_is_neither_refused_nor_flagged(array $case): void
    {
        AttackCorpusTest::configure((array) ($case['config'] ?? []));

        $response = AttackCorpusTest::send($this, (array) $case['request'], AttackCorpusTest::addressFor('legit-' . $case['id']));

        $this->assertNotContains($response->getStatusCode(), [403, 429], "{$case['id']} ({$case['title']}) was refused");

        $allowed = array_map('intval', array_keys((array) ($case['allow'] ?? [])));
        $unexpected = array_values(array_diff(AttackCorpusTest::ruleIdsOf($response), $allowed));

        $this->assertSame([], $unexpected, "{$case['id']} ({$case['title']}) matched rules it should not: " . implode(', ', $unexpected));
    }

    #[Test]
    public function every_tolerated_match_says_why(): void
    {
        $this->assertGreaterThan(30, count(self::cases()), 'the legitimate corpus is too small to mean anything');

        foreach (self::cases() as [$case]) {
            foreach ((array) ($case['allow'] ?? []) as $id => $reason) {
                $this->assertIsString($reason, "{$case['id']}: allow {$id} needs a reason");
                $this->assertGreaterThan(20, strlen((string) $reason), "{$case['id']}: the reason for allowing {$id} is too short to be one");
            }
        }
    }
}
