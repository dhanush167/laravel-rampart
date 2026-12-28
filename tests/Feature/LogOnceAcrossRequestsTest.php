<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\DdosMonitor;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;

/**
 * Under PHP-FPM or mod_php every request starts with empty statics, so a warning
 * guarded by a static flag was written on every request. Clearing the statics is
 * what the next request looks like.
 */
class LogOnceAcrossRequestsTest extends TestCase
{
    /** What a new PHP-FPM request is: every static back to its start, the cache untouched. */
    private function nextRequest(): void
    {
        (new \ReflectionProperty(DdosMonitor::class, 'ddosCacheWarned'))->setValue(null, false);
        (new \ReflectionProperty(DdosMonitor::class, 'loggedOnce'))->setValue(null, []);
    }

    #[Test]
    public function a_lasting_problem_is_written_down_once_not_once_per_request(): void
    {
        config(['cache.default' => 'array', 'threat-detection.counters.driver' => 'none']);
        Log::spy();

        for ($i = 0; $i < 5; $i++) {
            $this->nextRequest();
            (new DdosMonitor)->record('203.0.113.9');
        }

        Log::shouldHaveReceived('warning')->withArgs(fn (string $m) => str_contains($m, 'DDoS detection is disabled'))->once();
    }

    #[Test]
    public function it_is_said_again_after_an_hour(): void
    {
        config(['cache.default' => 'array', 'threat-detection.counters.driver' => 'none']);
        Log::spy();

        (new DdosMonitor)->record('203.0.113.9');
        $this->travel(61)->minutes();
        $this->nextRequest();
        (new DdosMonitor)->record('203.0.113.9');

        Log::shouldHaveReceived('warning')->withArgs(fn (string $m) => str_contains($m, 'DDoS detection is disabled'))->twice();
    }

    #[Test]
    public function without_a_cache_it_falls_back_to_once_per_process(): void
    {
        config(['threat-detection.counters.driver' => 'none']);
        Cache::shouldReceive('add')->andThrow(new \RuntimeException('cache down'));
        Log::spy();

        (new DdosMonitor)->record('203.0.113.9');
        (new DdosMonitor)->record('203.0.113.9');

        Log::shouldHaveReceived('warning')->withArgs(fn (string $m) => str_contains($m, 'DDoS detection is disabled'))->once();
    }
}
