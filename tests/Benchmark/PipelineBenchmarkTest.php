<?php

namespace Dhanush167\ThreatDetection\Tests\Benchmark;

use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Stats\TrafficStats;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * What the firewall costs per request, measured rather than guessed.
 *
 * Not part of the normal suite: timings are noise on a shared CI runner and a
 * benchmark must never fail a build. Run it by hand, before and after a change:
 *
 *     composer bench
 *     BENCH_N=2000 composer bench
 *
 * It prints milliseconds per request. Compare two runs on the same machine;
 * the absolute numbers only mean something for the hardware they ran on.
 *
 * The latency budget these numbers are checked against: under 2 ms added to a
 * clean request at p99, under 5 ms to a detected one. The database here is
 * in-memory SQLite, so a detected request's write is far cheaper than it will
 * be against a real server.
 */
class PipelineBenchmarkTest extends TestCase
{
    private int $n;

    protected function setUp(): void
    {
        parent::setUp();

        $this->n = max(50, (int) (getenv('BENCH_N') ?: 500));

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled' => true,
            'threat-detection.enabled_environments' => null,
            'threat-detection.detection_mode' => 'balanced',
            'threat-detection.skip_paths' => [],
            'threat-detection.only_paths' => [],
            'threat-detection.queue.enabled' => false,
            'threat-detection.notifications.enabled' => false,
            'threat-detection.ddos.threshold' => PHP_INT_MAX,
        ]);
    }

    /** @param  callable(): void  $work */
    private function time(string $label, callable $work, ?float $baselineMs = null): float
    {
        for ($i = 0; $i < 20; $i++) {
            $work();
        }

        $samples = [];

        for ($i = 0; $i < $this->n; $i++) {
            $start = hrtime(true);
            $work();
            $samples[] = (hrtime(true) - $start) / 1e6;
        }

        sort($samples);

        $mean = array_sum($samples) / count($samples);
        $p99 = $samples[(int) floor(count($samples) * 0.99) - 1];

        fwrite(STDERR, sprintf(
            "  %-44s mean %7.3f ms   p99 %7.3f ms%s\n",
            $label,
            $mean,
            $p99,
            $baselineMs === null ? '' : sprintf('   (+%.3f ms over bare)', max(0, $mean - $baselineMs))
        ));

        return $mean;
    }

    /** @return array<string, array<string, string>> */
    private function corpus(): array
    {
        $headers = json_encode([
            'user-agent' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131 Safari/537.36',
            'accept' => 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
        ]);

        return [
            'clean GET' => ['path' => '/products/42', 'query' => json_encode(['page' => '2', 'sort' => 'price']), 'body' => '', 'headers' => $headers, 'raw' => 'page=2&sort=price'],
            'clean JSON 4 KB' => ['path' => '/api/orders', 'query' => '', 'body' => json_encode(['items' => array_fill(0, 40, ['sku' => 'AB-1234', 'qty' => 2, 'note' => 'Please deliver after 5pm, thanks!']), 'email' => 'a@b.com']), 'headers' => $headers, 'raw' => ''],
            'clean 60 KB text body' => ['path' => '/post', 'query' => '', 'body' => json_encode(['content' => str_repeat('Lorem ipsum dolor sit amet (consectetur) adipiscing; elit. ', 1000)]), 'headers' => $headers, 'raw' => ''],
            'SQL injection in query' => ['path' => '/search', 'query' => json_encode(['q' => "1' UNION SELECT password FROM users--"]), 'body' => '', 'headers' => $headers, 'raw' => 'q=1%27%20UNION'],
        ];
    }

    #[Test]
    public function benchmark(): void
    {
        $service = app(ThreatDetectionService::class);
        $middleware = $this->app->make(ThreatDetectionMiddleware::class);
        $next = static fn (): Response => new Response('OK', 200);

        fwrite(STDERR, sprintf("\nPHP %s, %d iterations per case\n\n  Pattern scan alone\n", PHP_VERSION, $this->n));

        foreach ($this->corpus() as $label => $segments) {
            $this->time($label, fn () => $service->detectThreatPatternsWithContext($segments, 'bench'));
        }

        fwrite(STDERR, "\n  Whole middleware, per request (bare = request + empty handler)\n");

        $bare = $this->time('bare: no firewall', fn () => $next(Request::create('/products/42?page=2&sort=price', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9'])));

        $this->time('clean GET through the middleware', fn () => $middleware->handle(
            Request::create('/products/42?page=2&sort=price', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9']),
            $next
        ), $bare);

        $this->time('clean JSON POST through the middleware', fn () => $middleware->handle(
            Request::create('/api/orders', 'POST', [], [], [], ['REMOTE_ADDR' => '203.0.113.9', 'CONTENT_TYPE' => 'application/json'], (string) json_encode(['items' => array_fill(0, 40, ['sku' => 'AB-1234', 'qty' => 2]), 'email' => 'a@b.com'])),
            $next
        ), $bare);

        // A detected request writes a row. Cleared each time so deduplication
        // does not turn every iteration after the first into a clean one.
        $probe = fn () => Request::create('/.env', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9']);

        config(['threat-detection.queue.defer' => false]);
        $this->time('probe, written before the response', function () use ($middleware, $probe, $next) {
            Cache::flush();
            $middleware->handle($probe(), $next);
        }, $bare);

        config(['threat-detection.queue.defer' => true]);
        $this->time('probe, write deferred (response time only)', function () use ($middleware, $probe, $next) {
            Cache::flush();
            $middleware->handle($probe(), $next);
        }, $bare);

        $this->app->terminate();

        // The firewall: what enforcement adds to a request that is not an attack
        // (a pause check, a ban lookup, a mode check), and what a refusal costs.
        fwrite(STDERR, "\n  FirewallMiddleware, per request (compare with the passive middleware above)\n");

        $firewall = $this->app->make(FirewallMiddleware::class);
        $clean = fn () => Request::create('/products/42?page=2&sort=price', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9']);

        config(['threat-detection.firewall.mode' => 'monitor']);
        $this->time('clean GET, monitor mode', fn () => $firewall->handle($clean(), $next), $bare);

        config(['threat-detection.firewall.mode' => 'enforce']);
        $this->time('clean GET, enforce mode (statistics on)', fn () => $firewall->handle($clean(), $next), $bare);

        config(['threat-detection.stats.enabled' => false]);
        $this->time('clean GET, enforce mode, statistics off', fn () => $firewall->handle($clean(), $next), $bare);
        config(['threat-detection.stats.enabled' => true]);

        // What the counting costs *after* the response has been sent: one counter
        // write for each measure a request touched (here, just `requests`).
        $stats = $this->app->make(TrafficStats::class);
        $this->time('after the response: write one measure', function () use ($stats) {
            $stats->count('requests');
            $stats->flush();
        });

        // Two policies that apply to every request: what limits add when they are in use.
        config(['threat-detection.limits.policies' => [
            'site' => ['limit' => 100000, 'per' => 60, 'by' => 'ip'],
            'search' => ['limit' => 100000, 'per' => 60, 'by' => 'ip', 'paths' => ['products/*']],
        ]]);
        $this->time('clean GET, enforce, two rate-limit policies', fn () => $firewall->handle($clean(), $next), $bare);
        config(['threat-detection.limits.policies' => []]);

        // A login attempt is checked against the failed-login lock before the controller runs.
        $login = fn () => Request::create('/login', 'POST', ['email' => 'ann@example.com', 'password' => 'x'], [], [], ['REMOTE_ADDR' => '203.0.113.9']);
        $this->time('login POST, enforce (lock checked)', fn () => $firewall->handle($login(), $next), $bare);

        $notFound = static fn (): Response => new Response('nope', 404);
        $this->time('clean GET that 404s (counted)', fn () => $firewall->handle($clean(), $notFound), $bare);

        $attack = fn () => Request::create('/search?q=' . urlencode("1' UNION SELECT password FROM users--"), 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.9']);

        config(['threat-detection.firewall.bans.enabled' => false]);
        $this->time('attack, refused (enforce, no ban)', function () use ($firewall, $attack, $next) {
            Cache::flush();
            $firewall->handle($attack(), $next);
        }, $bare);

        $this->app->terminate();

        fwrite(STDERR, "\n");
        $this->assertTrue(true);
    }
}
