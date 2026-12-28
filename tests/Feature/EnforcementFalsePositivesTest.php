<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * What enforcement does to legitimate traffic, with nothing tuned.
 *
 * The package already keeps a corpus of legitimate requests (LegitimateTrafficCorpusTest)
 * and a second, honest list of legitimate content that looks like an attack. Replayed
 * here with the firewall in enforce mode and every default left alone, they say how many
 * real users would have been refused on day one. That number is the reason enforcement
 * starts in monitor mode, and it is pinned so it cannot drift unnoticed.
 */
class EnforcementFalsePositivesTest extends FirewallTestCase
{
    private const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    protected function setUp(): void
    {
        parent::setUp();

        Route::middleware('threat-detection.firewall')->any('/{path}', fn () => 'ok')->where('path', '.*');
    }

    /** @return array<string, string> */
    private function browser(): array
    {
        return ['REMOTE_ADDR' => self::CLIENT, 'HTTP_USER_AGENT' => self::BROWSER];
    }

    /** Whether the firewall refused it. */
    private function refused(callable $send): bool
    {
        Cache::flush();
        DB::table('threat_logs')->delete();

        return $send()->getStatusCode() === 403;
    }

    // ── ordinary traffic is never refused ─────────────────────────────────

    /** @param  array<string, string>  $body */
    #[Test]
    #[DataProvider('pii')]
    public function an_identifier_shaped_like_pii_is_never_refused(array $body): void
    {
        $this->assertFalse($this->refused(fn () => $this->call('POST', '/orders', $body, [], [], $this->browser())));
    }

    #[Test]
    #[DataProvider('searches')]
    public function an_ordinary_search_is_never_refused(string $query): void
    {
        $this->assertFalse($this->refused(fn () => $this->call('GET', '/search?q=' . urlencode($query), [], [], [], $this->browser())), $query);
    }

    #[Test]
    #[DataProvider('prose')]
    public function ordinary_prose_is_never_refused(string $body): void
    {
        $this->assertFalse($this->refused(fn () => $this->call('POST', '/support/tickets', ['body' => $body], [], [], $this->browser())), $body);
    }

    /** @return array<string, array<int, array<string, string>>> */
    public static function pii(): array
    {
        return LegitimateTrafficCorpusTest::identifiersShapedLikePii();
    }

    /** @return array<string, array<int, string>> */
    public static function searches(): array
    {
        return LegitimateTrafficCorpusTest::harmlessSearchQueries();
    }

    /** @return array<string, array<int, string>> */
    public static function prose(): array
    {
        return LegitimateTrafficCorpusTest::harmlessProse();
    }

    // ── content that looks like an attack ─────────────────────────────────

    /**
     * Each of these is a real person writing something ordinary, and each looks
     * like an attack to a pattern. Whether it is refused, with nothing tuned.
     *
     * @return array<string, array{0: callable(self): TestResponse, 1: bool}>
     */
    public static function looksLikeAnAttack(): array
    {
        $post = fn (string $path, array $body) => fn (self $t) => $t->call('POST', $path, $body, [], [], $t->browser());
        $get = fn (string $path) => fn (self $t) => $t->call('GET', $path, [], [], [], $t->browser());

        return [
            'sql tutorial in a search box' => [$get('/search?q=' . urlencode('how to write a UNION SELECT in postgres')), true],
            'javascript snippet in a blog post' => [$post('/blog/posts', ['body' => "Paste this into your layout:\n<script>window.dataLayer=[];</script>\nThen deploy."]), true],
            'php snippet in a blog post' => [$post('/blog/posts', ['body' => 'Never call system("rm -rf /tmp/x") on user input.']), true],
            'an html attribute tip in a blog post' => [$post('/blog/posts', ['body' => 'Use <img src=logo.png onerror="this.src=fallback.png"> for a graceful fallback.']), true],
            'a traversal explainer in documentation' => [$post('/docs/submit', ['body' => 'A path like ../../etc/passwd is the classic traversal payload.']), true],
            'a pasted sql error in a support ticket' => [$post('/support/tickets', ['body' => 'I get SQLSTATE[42S02]: Base table not found: SELECT * FROM users WHERE id = 1']), true],

            // One medium finding alone (3) is below the threshold of 5.
            'a legitimate relative file path' => [$get('/files/download?path=' . urlencode('reports/2026/../2025/q4.pdf')), false],
            'a windows path in a blog post' => [$post('/blog/posts', ['body' => 'On Windows the config lives at C:\\inetpub\\web.config']), false],
            'a markdown link through a redirector' => [$post('/blog/posts', ['body' => 'See [the docs](https://example.com/redirect?url=https://example.com/next)']), false],

            // Low severity: recorded, and by firewall.paranoia_level never able to refuse.
            'a blade syntax question in a search box' => [$get('/search?q=' . urlencode('what does {{ }} mean in blade')), false],
            'a placeholder syntax question' => [$get('/search?q=' . urlencode('${price} placeholder syntax')), false],
        ];
    }

    /**
     * @param  callable(self): TestResponse  $send
     */
    #[Test]
    #[DataProvider('looksLikeAnAttack')]
    public function content_that_looks_like_an_attack_is_refused_exactly_when_documented(callable $send, bool $refused): void
    {
        $this->assertSame($refused, $this->refused(fn () => $send($this)));
    }

    #[Test]
    public function the_documented_day_one_cost_is_six_of_eleven(): void
    {
        $refused = 0;

        foreach (self::looksLikeAnAttack() as [$send, $expected]) {
            $refused += $this->refused(fn () => $send($this)) ? 1 : 0;
        }

        $this->assertSame(6, $refused, 'the number of legitimate requests an untuned enforce mode refuses changed: update docs/enforcement.md');
    }

    // ── and the tuning that fixes it works ────────────────────────────────

    #[Test]
    public function exempting_the_rich_text_fields_stops_the_refusals_for_those_fields_only(): void
    {
        config(['threat-detection.safe_fields' => ['body']]);

        $cms = $this->call('POST', '/blog/posts', ['body' => '<script>window.dataLayer=[];</script>'], [], [], $this->browser());
        $cms->assertOk();

        Cache::flush();

        // The same payload anywhere else is still an attack.
        $this->call('GET', '/search?q=' . urlencode('<script>alert(1)</script>'), [], [], [], $this->browser())->assertForbidden();
    }

    #[Test]
    public function monitor_mode_shows_every_one_of_them_before_anyone_is_refused(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);
        $wouldBlock = 0;

        foreach (self::looksLikeAnAttack() as [$send]) {
            Cache::flush();
            DB::table('threat_logs')->delete();

            $this->assertTrue($send($this)->isOk(), 'monitor mode refused a request');

            $wouldBlock += DB::table('threat_logs')->where('action_taken', 'would_block')->exists() ? 1 : 0;
        }

        $this->assertSame(6, $wouldBlock, 'monitor mode must predict exactly what enforce mode would refuse');
    }
}
