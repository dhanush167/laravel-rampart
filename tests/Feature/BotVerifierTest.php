<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Limits\BotVerifier;
use Dhanush167\ThreatDetection\Tests\Support\FakeDns;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class BotVerifierTest extends TestCase
{
    private const GOOGLE = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    protected function setUp(): void
    {
        parent::setUp();

        config(['cache.default' => 'array']);
        Cache::flush();
    }

    private function request(?string $agent): Request
    {
        return Request::create('/', 'GET', [], [], [], $agent === null ? [] : ['HTTP_USER_AGENT' => $agent]);
    }

    // ── the two-step check ────────────────────────────────────────────────

    #[Test]
    public function a_crawler_whose_dns_is_as_published_is_verified(): void
    {
        $verifier = new BotVerifier(FakeDns::withGooglebot());

        $this->assertTrue($verifier->verify('66.249.66.1', 'googlebot'));
    }

    #[Test]
    public function an_address_that_resolves_back_to_somebody_elses_domain_fails(): void
    {
        $dns = new FakeDns(['203.0.113.9' => 'host.attacker.example'], ['host.attacker.example' => ['203.0.113.9']]);

        $this->assertFalse((new BotVerifier($dns))->verify('203.0.113.9', 'googlebot'));
    }

    #[Test]
    public function an_attacker_who_controls_their_own_reverse_dns_still_fails_the_forward_check(): void
    {
        // They publish a reverse record claiming googlebot.com. They cannot make
        // googlebot.com's own forward records point back at them.
        $dns = new FakeDns(['203.0.113.9' => 'crawl-1.googlebot.com'], ['crawl-1.googlebot.com' => ['66.249.66.1']]);

        $this->assertFalse((new BotVerifier($dns))->verify('203.0.113.9', 'googlebot'));
    }

    #[Test]
    public function a_host_that_looks_like_the_domain_but_is_not_under_it_fails(): void
    {
        $dns = new FakeDns(['203.0.113.9' => 'googlebot.com.attacker.example'], ['googlebot.com.attacker.example' => ['203.0.113.9']]);

        $this->assertFalse((new BotVerifier($dns))->verify('203.0.113.9', 'googlebot'));

        $dns = new FakeDns(['203.0.113.9' => 'evilgooglebot.com'], ['evilgooglebot.com' => ['203.0.113.9']]);
        $this->assertFalse((new BotVerifier($dns))->verify('203.0.113.9', 'googlebot'), 'a suffix needs its leading dot');
    }

    #[Test]
    public function an_address_with_no_reverse_record_fails(): void
    {
        $this->assertFalse((new BotVerifier(new FakeDns))->verify('203.0.113.9', 'googlebot'));
    }

    #[Test]
    public function the_forward_check_may_return_several_addresses(): void
    {
        $dns = new FakeDns(['66.249.66.1' => 'crawl.googlebot.com'], ['crawl.googlebot.com' => ['66.249.66.9', '66.249.66.1']]);

        $this->assertTrue((new BotVerifier($dns))->verify('66.249.66.1', 'googlebot'));
    }

    #[Test]
    public function ipv6_addresses_are_compared_as_addresses_not_as_text(): void
    {
        $dns = new FakeDns(['2001:4860:4801:10::1' => 'CRAWL.GoogleBot.com'], ['crawl.googlebot.com' => ['2001:4860:4801:0010:0000:0000:0000:0001']]);

        $this->assertTrue((new BotVerifier($dns))->verify('2001:4860:4801:10::1', 'googlebot'));
    }

    #[Test]
    public function each_engine_is_held_to_its_own_domains(): void
    {
        $dns = new FakeDns(['157.55.39.1' => 'msnbot-157-55-39-1.search.msn.com'], ['msnbot-157-55-39-1.search.msn.com' => ['157.55.39.1']]);
        $verifier = new BotVerifier($dns);

        $this->assertTrue($verifier->verify('157.55.39.1', 'bingbot'));
        $this->assertFalse($verifier->verify('157.55.39.1', 'googlebot'), 'a Bing host is not a Google host');
    }

    #[Test]
    public function a_dns_failure_is_a_failed_check_and_is_logged_not_thrown(): void
    {
        Log::spy();
        $verifier = new BotVerifier(new FakeDns(throws: new \RuntimeException('resolver down')));

        $this->assertFalse($verifier->verify('66.249.66.1', 'googlebot'));

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'verification for 66.249.66.1 failed'))->once();
    }

    // ── what the request path does ────────────────────────────────────────

    #[Test]
    public function a_request_without_a_crawler_user_agent_is_never_exempt_and_never_asks_dns(): void
    {
        $dns = FakeDns::withGooglebot();
        $verifier = new BotVerifier($dns);

        $this->assertFalse($verifier->exempt($this->request(null), '66.249.66.1'));
        $this->assertFalse($verifier->exempt($this->request('Mozilla/5.0 Chrome/120'), '66.249.66.1'));

        app()->terminate();
        $this->assertSame(0, $dns->asked);
    }

    #[Test]
    public function the_first_request_gets_the_benefit_of_the_doubt_and_dns_is_asked_only_after_the_response(): void
    {
        $dns = FakeDns::withGooglebot();
        $verifier = new BotVerifier($dns);

        $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '66.249.66.1'));
        $this->assertSame(0, $dns->asked, 'DNS must never be asked in the request path');

        app()->terminate();

        $this->assertGreaterThan(0, $dns->asked);
        $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '66.249.66.1'), 'and the verdict is now known');
    }

    #[Test]
    public function a_forged_claim_is_exempt_once_and_then_not(): void
    {
        $verifier = new BotVerifier(FakeDns::withGooglebot());

        $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '203.0.113.9'));
        app()->terminate();

        $this->assertFalse($verifier->exempt($this->request(self::GOOGLE), '203.0.113.9'));
    }

    #[Test]
    public function the_lookup_is_run_once_per_address_not_once_per_request(): void
    {
        $dns = FakeDns::withGooglebot();
        $verifier = new BotVerifier($dns);

        foreach (range(1, 20) as $ignored) {
            $verifier->exempt($this->request(self::GOOGLE), '66.249.66.1');
        }

        app()->terminate();

        $this->assertSame(2, $dns->asked, 'one reverse and one forward lookup, however many requests');
    }

    #[Test]
    public function a_verified_verdict_is_remembered_for_a_day_and_a_failed_one_for_an_hour(): void
    {
        $dns = FakeDns::withGooglebot();
        $verifier = new BotVerifier($dns);

        $verifier->verify('66.249.66.1', 'googlebot');
        $verifier->verify('203.0.113.9', 'googlebot');

        $this->travel(2)->hours();

        $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '66.249.66.1'), 'a day, still trusted');

        $asked = $dns->asked;
        $verifier->exempt($this->request(self::GOOGLE), '203.0.113.9');   // the failure has expired: back to the benefit of the doubt, and a new check
        app()->terminate();

        $this->assertGreaterThan($asked, $dns->asked, 'a failed check is not held against an address for ever');
    }

    /**
     * Octane: one process, many requests. The process remembered that a check had
     * been started and never that it had ended, so once the failed verdict expired
     * a forged crawler was exempt until the worker was restarted.
     */
    #[Test]
    public function a_forged_claim_is_checked_again_in_a_process_that_lives_on(): void
    {
        $dns = FakeDns::withGooglebot();
        $verifier = new BotVerifier($dns);
        $endRequest = function (): void {
            $this->app->terminate();
            // Each request has an application of its own there, so its callbacks run once.
            (new \ReflectionProperty($this->app, 'terminatingCallbacks'))->setValue($this->app, []);
        };

        foreach (range(1, 3) as $hour) {
            $asked = $dns->asked;

            $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '203.0.113.9'));
            $endRequest();

            $this->assertGreaterThan($asked, $dns->asked, "not checked in hour {$hour}");
            $this->assertFalse($verifier->exempt($this->request(self::GOOGLE), '203.0.113.9'), "exempt after a failed check in hour {$hour}");

            $this->travel(61)->minutes();
        }
    }

    #[Test]
    public function a_cache_that_keeps_nothing_exempts_nobody(): void
    {
        config(['cache.default' => 'null', 'cache.stores.null' => ['driver' => 'null']]);

        $this->assertFalse((new BotVerifier(FakeDns::withGooglebot()))->exempt($this->request(self::GOOGLE), '66.249.66.1'));
    }

    #[Test]
    public function the_number_of_lookups_started_is_bounded_and_beyond_it_a_claim_earns_no_exemption(): void
    {
        config(['threat-detection.limits.bots.max_lookups_per_minute' => 3]);
        $dns = new FakeDns;
        $verifier = new BotVerifier($dns);

        // A botnet forging Googlebot, one address each.
        $exempt = 0;

        foreach (range(1, 10) as $i) {
            $exempt += $verifier->exempt($this->request(self::GOOGLE), "203.0.113.{$i}") ? 1 : 0;
        }

        $this->assertSame(3, $exempt, 'only as many as can be checked get the benefit of the doubt');

        app()->terminate();

        // Empty DNS has no host to look forward from, so each lookup is one reverse query.
        $this->assertSame(3, $dns->asked, 'ten forged crawlers must cost three lookups, not ten');
    }

    #[Test]
    public function the_budget_comes_back_each_minute_and_a_real_crawler_is_then_verified(): void
    {
        config(['threat-detection.limits.bots.max_lookups_per_minute' => 1]);
        $verifier = new BotVerifier(FakeDns::withGooglebot());

        $verifier->exempt($this->request(self::GOOGLE), '203.0.113.1');
        $this->assertFalse($verifier->exempt($this->request(self::GOOGLE), '66.249.66.1'), 'the budget is spent');

        $this->travel(61)->seconds();

        $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '66.249.66.1'));
        app()->terminate();
        $this->assertTrue($verifier->exempt($this->request(self::GOOGLE), '66.249.66.1'), 'and now it is verified');
    }

    #[Test]
    public function with_no_counter_backend_no_lookup_is_ever_started(): void
    {
        config(['threat-detection.counters.driver' => 'none']);
        $dns = FakeDns::withGooglebot();

        $this->assertFalse((new BotVerifier($dns))->exempt($this->request(self::GOOGLE), '66.249.66.1'));

        app()->terminate();
        $this->assertSame(0, $dns->asked);
    }

    #[Test]
    public function the_crawler_is_recognised_whatever_the_case_and_the_list_is_configurable(): void
    {
        $verifier = new BotVerifier(new FakeDns);

        $this->assertSame('googlebot', $verifier->claims($this->request('GOOGLEBOT/2.1')));
        $this->assertNull($verifier->claims($this->request('MyBot/1.0')));

        config(['threat-detection.limits.bots.allow' => ['mybot' => ['.mybot.example']]]);

        $this->assertSame('mybot', $verifier->claims($this->request('MyBot/1.0')));
        $this->assertNull($verifier->claims($this->request('Googlebot/2.1')));
    }

    #[Test]
    public function with_verification_off_nobody_is_exempt(): void
    {
        config(['threat-detection.limits.bots.verify' => false]);

        $this->assertFalse((new BotVerifier(FakeDns::withGooglebot()))->exempt($this->request(self::GOOGLE), '66.249.66.1'));
    }

    #[Test]
    public function an_unreadable_cache_means_not_exempt(): void
    {
        Cache::shouldReceive('get')->andThrow(new \RuntimeException('cache down'));

        $this->assertFalse((new BotVerifier(FakeDns::withGooglebot()))->exempt($this->request(self::GOOGLE), '66.249.66.1'));
    }

    /** @return array<string, array{0: string}> */
    public static function crawlers(): array
    {
        return [
            'googlebot' => ['Mozilla/5.0 (compatible; Googlebot/2.1)'],
            'bingbot' => ['Mozilla/5.0 (compatible; bingbot/2.0)'],
            'applebot' => ['Mozilla/5.0 (Applebot/0.1)'],
            'yandex' => ['Mozilla/5.0 (compatible; YandexBot/3.0)'],
            'baidu' => ['Mozilla/5.0 (compatible; Baiduspider/2.0)'],
        ];
    }

    #[Test]
    #[DataProvider('crawlers')]
    public function every_shipped_crawler_is_recognised(string $agent): void
    {
        $this->assertNotNull((new BotVerifier(new FakeDns))->claims($this->request($agent)));
    }
}
