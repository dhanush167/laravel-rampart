<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Limits\LimitPolicy;
use Dhanush167\ThreatDetection\Support\PathMatcher;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

class PathMatcherTest extends TestCase
{
    /** @return array<string, array{0: array<int, mixed>, 1: string, 2: bool}> */
    public static function paths(): array
    {
        return [
            'the path itself' => [['login'], 'login', true],
            'slashes at the front do not matter' => [['/login'], '/login', true],
            'an encoded letter' => [['login'], '%6cogin', true],
            'an encoded slash, as the router reads it' => [['api/*'], 'api%2Fitems', true],
            'a wildcard over an encoded path' => [['auth/*'], '%61uth/signin', true],
            'a pattern written encoded still matches what was sent' => [['caf%C3%A9'], 'caf%C3%A9', true],
            'decoded once, as the router does, not twice' => [['login'], '%256cogin', false],
            'another path' => [['login'], 'logout', false],
            'nothing to match' => [[], 'login', false],
            'entries that are not patterns are ignored' => [[null, '', 5, ['login']], 'login', false],
        ];
    }

    /** @param  array<int, mixed>  $patterns */
    #[Test]
    #[DataProvider('paths')]
    public function a_path_is_matched_the_way_the_router_sees_it(array $patterns, string $uri, bool $expected): void
    {
        $this->assertSame($expected, PathMatcher::matches($patterns, $uri));
    }

    #[Test]
    public function a_rate_limit_covers_the_encoded_spelling_of_its_paths(): void
    {
        $policy = new LimitPolicy('api', 10, 60, ['ip'], ['api/*'], ['POST']);

        $this->assertTrue($policy->appliesTo(Request::create('/%61pi/items', 'POST'), '%61pi/items'));
        $this->assertFalse($policy->appliesTo(Request::create('/%61pi/items', 'GET'), '%61pi/items'));
        $this->assertTrue((new LimitPolicy('all', 10, 60, ['ip'], null, null))->appliesTo(Request::create('/x'), 'x'));
    }
}
