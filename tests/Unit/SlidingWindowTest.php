<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Limits\LimitPolicy;
use Dhanush167\ThreatDetection\Limits\SlidingWindow;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class SlidingWindowTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['cache.default' => 'array']);
        Cache::flush();
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /** Stand at a given second inside a 60-second window. */
    private function at(int $secondInWindow, int $windowNumber = 1000): void
    {
        Carbon::setTestNow(Carbon::createFromTimestamp($windowNumber * 60 + $secondInWindow));
    }

    #[Test]
    public function it_counts_and_refuses_the_request_after_the_limit(): void
    {
        $this->at(10);
        $window = new SlidingWindow;

        foreach (range(1, 5) as $i) {
            $a = $window->attempt('k', 5, 60);
            $this->assertFalse($a->exceeded(), "request {$i} of 5");
            $this->assertSame(5 - $i, $a->remaining());
        }

        $this->assertTrue($window->attempt('k', 5, 60)->exceeded(), 'the sixth');
    }

    #[Test]
    public function keys_are_independent(): void
    {
        $this->at(10);
        $window = new SlidingWindow;

        foreach (range(1, 6) as $ignored) {
            $window->attempt('a', 5, 60);
        }

        $this->assertFalse($window->attempt('b', 5, 60)->exceeded());
    }

    /**
     * The seam a fixed window has. Five requests in the last second of a minute
     * and five in the first of the next are ten in two seconds, against a limit of
     * five a minute.
     */
    #[Test]
    public function a_burst_across_a_boundary_is_not_a_fresh_allowance(): void
    {
        $window = new SlidingWindow;

        $this->at(59);
        foreach (range(1, 5) as $ignored) {
            $this->assertFalse($window->attempt('k', 5, 60)->exceeded());
        }

        $this->at(0, 1001);

        $this->assertTrue($window->attempt('k', 5, 60)->exceeded(), 'a fixed window would have allowed all five again');
    }

    #[Test]
    public function the_allowance_returns_gradually_as_the_window_slides(): void
    {
        $window = new SlidingWindow;

        $this->at(30);
        foreach (range(1, 10) as $ignored) {
            $window->attempt('k', 10, 60);
        }

        // Half a minute into the next window, about half of those ten no longer count.
        $this->at(30, 1001);
        $estimate = $window->peek('k', 60);

        $this->assertEqualsWithDelta(5.0, $estimate, 0.01);
        $this->assertFalse($window->attempt('k', 10, 60)->exceeded());
    }

    #[Test]
    public function a_client_that_stops_is_clear_and_one_that_keeps_going_is_not(): void
    {
        $window = new SlidingWindow;

        // Both go over the limit in the first window.
        $this->at(5, 1000);
        foreach (range(1, 8) as $ignored) {
            $window->attempt('stops', 5, 60);
            $window->attempt('persists', 5, 60);
        }

        // In the next, one of them goes quiet and the other carries on, refused or not.
        $this->at(5, 1001);
        foreach (range(1, 8) as $ignored) {
            $window->attempt('persists', 5, 60);
        }

        // In the one after that, the quiet one has nothing counted against it.
        $this->at(5, 1002);

        $this->assertFalse($window->attempt('stops', 5, 60)->exceeded(), 'a client that went quiet for a window should be clear');
        $this->assertTrue($window->attempt('persists', 5, 60)->exceeded(), 'a client that kept hammering should still be limited');
    }

    #[Test]
    public function without_a_counter_backend_nothing_is_limited(): void
    {
        config(['threat-detection.counters.driver' => 'none']);

        $this->assertNull((new SlidingWindow)->attempt('k', 1, 60));
        $this->assertNull((new SlidingWindow)->peek('k', 60));
    }

    #[Test]
    public function a_nonsense_limit_or_window_limits_nothing_rather_than_everything(): void
    {
        $window = new SlidingWindow;

        $this->assertNull($window->attempt('k', 0, 60));
        $this->assertNull($window->attempt('k', 5, 0));
        $this->assertNull($window->attempt('k', -3, 60));
    }

    /** @return array<string, array{0: int, 1: int, 2: int, 3: int}> */
    public static function scenarios(): array
    {
        return [
            'just over, early in the window' => [5, 60, 6, 3],
            'just over, late in the window' => [5, 60, 6, 55],
            'far over' => [5, 60, 40, 20],
            'a tight limit' => [1, 60, 3, 30],
            'a generous limit' => [100, 60, 150, 10],
            'a long window' => [10, 3600, 14, 1800],
            'a short window' => [3, 10, 9, 4],
            'on the boundary' => [5, 60, 9, 0],
        ];
    }

    /**
     * The Retry-After a client is given has to be true: wait that long, send
     * nothing, and the estimate is back at the limit. Wait a little less and it
     * is not. A client that obeys the header should be let in, and one that does
     * not should not be.
     */
    #[Test]
    #[DataProvider('scenarios')]
    public function retry_after_is_the_time_the_client_really_has_to_wait(int $limit, int $per, int $hits, int $second): void
    {
        $window = new SlidingWindow;

        $start = 2000 * $per;
        Carbon::setTestNow(Carbon::createFromTimestamp($start + $second));

        $allowance = null;

        foreach (range(1, $hits) as $ignored) {
            $allowance = $window->attempt('k', $limit, $per);
        }

        $this->assertTrue($allowance->exceeded());
        $wait = $allowance->retryAfter;
        $this->assertGreaterThanOrEqual(1, $wait);

        Carbon::setTestNow(Carbon::createFromTimestamp($start + $second + $wait));
        $this->assertLessThanOrEqual($limit + 0.05, $window->peek('k', $per), "after the advertised {$wait}s the client should be under the limit");

        if ($wait > 1) {
            Carbon::setTestNow(Carbon::createFromTimestamp($start + $second + $wait - 1));
            $this->assertGreaterThan($limit - 0.001, $window->peek('k', $per) + 0.0, 'a second earlier it should not have been');
        }
    }

    #[Test]
    public function retry_after_is_zero_when_the_client_is_within_the_limit(): void
    {
        $this->at(10);

        $this->assertSame(0, (new SlidingWindow)->attempt('k', 5, 60)->retryAfter);
    }

    // ── policies as configured ────────────────────────────────────────────

    #[Test]
    public function a_policy_is_read_from_config_with_its_defaults(): void
    {
        $problems = [];
        $policies = LimitPolicy::fromConfig(['api' => ['limit' => 120, 'per' => 60]], $problems);

        $this->assertSame([], $problems);
        $this->assertSame(['ip'], $policies['api']->by);
        $this->assertNull($policies['api']->paths);
        $this->assertNull($policies['api']->methods);
        $this->assertFalse($policies['api']->needsUser());
    }

    #[Test]
    public function a_policy_with_a_mistake_is_skipped_and_named_not_guessed_at(): void
    {
        $problems = [];

        $policies = LimitPolicy::fromConfig([
            'good' => ['limit' => 5, 'per' => 60],
            'no limit' => ['per' => 60],
            'zero' => ['limit' => 0, 'per' => 60],
            'huge window' => ['limit' => 5, 'per' => 99999999],
            'not an array' => 'oops',
            'odd by' => ['limit' => 5, 'per' => 60, 'by' => ['ip', 'cookie', 'field:'], 'paths' => ['x']],
        ], $problems);

        $this->assertSame(['good', 'odd by'], array_keys($policies));
        $this->assertSame(['ip'], $policies['odd by']->by, 'the parts it understood are kept, the ones it did not are dropped');
        $this->assertCount(6, $problems);
    }

    #[Test]
    public function a_policy_applies_by_path_and_method(): void
    {
        $policy = LimitPolicy::fromConfig(['p' => ['limit' => 1, 'per' => 60, 'paths' => ['api/*', '/login'], 'methods' => ['post']]])['p'];

        $this->assertTrue($policy->appliesTo(Request::create('/api/x', 'POST'), 'api/x'));
        $this->assertTrue($policy->appliesTo(Request::create('/login', 'POST'), 'login'));
        $this->assertFalse($policy->appliesTo(Request::create('/api/x', 'GET'), 'api/x'), 'a method that is not listed');
        $this->assertFalse($policy->appliesTo(Request::create('/other', 'POST'), 'other'));
    }

    #[Test]
    public function by_user_is_recognised_as_needing_the_user(): void
    {
        $this->assertTrue(LimitPolicy::fromConfig(['p' => ['limit' => 1, 'per' => 60, 'by' => ['user', 'ip']]])['p']->needsUser());
    }
}
