<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Support\CrossSite;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Cache\ArrayStore;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * A page on another site can make its visitors' browsers send attacks here.
 *
 * Three attack URLs in `<img>` tags banned everybody who looked at that page. The
 * browser marks such requests, so they are counted apart and only that kind of
 * request is stopped. Whoever forges the mark is stopped by it all the same.
 */
class CrossSiteBansTest extends FirewallTestCase
{
    private const IMAGE = ['HTTP_SEC_FETCH_SITE' => 'cross-site', 'HTTP_SEC_FETCH_MODE' => 'no-cors', 'HTTP_SEC_FETCH_DEST' => 'image'];

    private const LINK = ['HTTP_SEC_FETCH_SITE' => 'cross-site', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'];

    private const OWN_PAGE = ['HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'cors', 'HTTP_SEC_FETCH_DEST' => 'empty'];

    private function visit(string $uri, array $headers = []): int
    {
        return $this->call('GET', $uri, [], [], [], ['REMOTE_ADDR' => self::CLIENT] + $headers)->getStatusCode();
    }

    private function bans(): int
    {
        return DB::table('threat_bans')->count();
    }

    #[Test]
    public function attack_urls_on_another_site_do_not_ban_the_visitor(): void
    {
        Event::fake([IpBanned::class]);

        foreach (range(1, 10) as $ignored) {
            $this->attack(headers: self::IMAGE)->assertForbidden();
        }

        $this->assertSame(0, $this->bans());
        Event::assertNotDispatched(IpBanned::class);

        $this->assertSame(200, $this->visit('/p'), 'typed in the address bar, or an old browser');
        $this->assertSame(200, $this->visit('/p', self::OWN_PAGE), 'the site itself');
        $this->assertSame(200, $this->visit('/p', self::LINK), 'a search result, or the way back from a payment page');
    }

    #[Test]
    public function forging_the_mark_does_not_keep_an_attacker_going(): void
    {
        foreach (range(1, 3) as $ignored) {
            $this->attack(headers: self::IMAGE)->assertForbidden();
        }

        // Not an attack any more, and refused: the same as a ban, for what carries the mark.
        $this->assertSame(403, $this->visit('/p', self::IMAGE));

        // And without the mark, or marked as an ordinary visit, it is an ordinary attacker.
        foreach ([[], self::LINK, []] as $headers) {
            $this->attack(headers: $headers)->assertForbidden();
        }

        $this->assertSame(1, $this->bans());
        $this->assertSame(403, $this->visit('/p'));
    }

    #[Test]
    public function it_ends_when_a_first_ban_would(): void
    {
        foreach (range(1, 3) as $ignored) {
            $this->attack(headers: self::IMAGE);
        }

        $this->travel(899)->seconds();
        $this->assertSame(403, $this->visit('/p', self::IMAGE));

        $this->travel(2)->seconds();
        $this->assertSame(200, $this->visit('/p', self::IMAGE));
    }

    #[Test]
    public function broken_images_and_probe_paths_on_another_site_do_not_make_the_visitor_a_scanner(): void
    {
        config(['threat-detection.limits.scanners' => ['enabled' => true, 'not_found' => 5, 'window' => 60, 'probes' => 3, 'probe_window' => 300]]);
        Route::middleware('threat-detection.firewall')->any('/{path}', fn () => response('nothing here', 404))->where('path', '.*');

        foreach (range(1, 5) as $i) {
            $this->assertSame(404, $this->visit("/gone-{$i}.png", self::IMAGE));
        }

        $this->assertSame(0, $this->bans());
        $this->assertSame(403, $this->visit('/gone-6.png', self::IMAGE), 'that kind of request is stopped');
        $this->assertSame(200, $this->visit('/p'), 'and nothing else');

        Cache::flush();

        foreach (['/.env', '/wp-login.php', '/phpmyadmin'] as $path) {
            $this->visit($path, self::IMAGE);
        }

        $this->assertSame(0, $this->bans());
        $this->assertSame(403, $this->visit('/p', self::IMAGE));
        $this->assertSame(200, $this->visit('/p'));
    }

    #[Test]
    public function it_does_nothing_while_monitoring_or_with_bans_off(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        foreach (range(1, 5) as $ignored) {
            $this->attack(headers: self::IMAGE)->assertOk();
        }

        config(['threat-detection.firewall.mode' => 'enforce', 'threat-detection.firewall.bans.enabled' => false]);

        foreach (range(1, 5) as $ignored) {
            $this->attack(headers: self::IMAGE)->assertForbidden();
        }

        $this->assertSame(200, $this->visit('/p', self::IMAGE));
    }

    #[Test]
    public function a_counter_that_cannot_be_read_does_not_let_the_attack_through(): void
    {
        Cache::extend('partly-down', fn () => Cache::repository(new class extends ArrayStore
        {
            public function get($key)
            {
                return str_contains($key, 'xs-hold') ? throw new \RuntimeException('read error') : parent::get($key);
            }
        }));
        config(['cache.default' => 'partly-down', 'cache.stores.partly-down' => ['driver' => 'partly-down']]);

        $this->attack(headers: self::IMAGE)->assertForbidden();
    }

    /** @return array<string, array{0: array<string, string>, 1: bool}> */
    public static function requests(): array
    {
        $link = ['Sec-Fetch-Site' => 'cross-site', 'Sec-Fetch-Mode' => 'navigate', 'Sec-Fetch-Dest' => 'document'];

        return [
            'an image' => [['Sec-Fetch-Site' => 'cross-site', 'Sec-Fetch-Mode' => 'no-cors', 'Sec-Fetch-Dest' => 'image'], true],
            'a frame' => [['Sec-Fetch-Dest' => 'iframe'] + $link, true],
            'a prefetched page' => [['Sec-Purpose' => 'prefetch'] + $link, true],
            'a prerendered page' => [['Sec-Purpose' => 'prefetch;prerender'] + $link, true],
            'only the site is known' => [['Sec-Fetch-Site' => 'Cross-Site'], true],
            'a link' => [$link, false],
            'the site itself' => [['Sec-Fetch-Site' => 'same-origin', 'Sec-Fetch-Mode' => 'cors', 'Sec-Fetch-Dest' => 'empty'], false],
            'a subdomain' => [['Sec-Fetch-Site' => 'same-site', 'Sec-Fetch-Mode' => 'no-cors', 'Sec-Fetch-Dest' => 'image'], false],
            'the address bar' => [['Sec-Fetch-Site' => 'none'] + $link, false],
            'no browser, or an old one' => [[], false],
        ];
    }

    /** @param  array<string, string>  $headers */
    #[Test]
    #[DataProvider('requests')]
    public function what_another_page_can_send_unseen_is_recognised(array $headers, bool $expected): void
    {
        $request = Request::create('/');
        $request->headers->add($headers);

        $this->assertSame($expected, CrossSite::embedded($request));
    }
}
