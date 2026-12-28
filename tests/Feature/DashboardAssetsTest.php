<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Controllers\AssetController;
use Dhanush167\ThreatDetection\Http\Middleware\AuthorizeThreatDetection;
use Dhanush167\ThreatDetection\Tests\TestCase;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Gate;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * The dashboard runs no code it did not ship.
 *
 * It used to load Alpine and Chart.js from a CDN. That page shows an
 * administrator this application's attack log, so a compromised CDN would have
 * executed in their session. The two scripts are now served by the package.
 */
class DashboardAssetsTest extends TestCase
{
    /** SHA-384 of the files as published on npm. See THIRD_PARTY_NOTICES.md. */
    private const DIGESTS = [
        'alpine.min.js' => '9Ax3MmS9AClxJyd5/zafcXXjxmwFhZCdsT6HJoJjarvCaAkJlk5QDzjLJm+Wdx5F',
        'chart.umd.min.js' => 'vsrfeLOOY6KuIYKDlmVH5UiBmgIdB1oEf7p01YgWHuqmOHfZr374+odEv96n9tNC',
    ];

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('threat-detection.dashboard.enabled', true);
        $app['config']->set('threat-detection.enabled', false);
        $app['config']->set('app.key', 'base64:' . base64_encode(random_bytes(32)));
    }

    // ── what ships ─────────────────────────────────────────────────────────

    /** @return array<string, array{string, string}> URL name, file */
    public static function bundled(): array
    {
        $cases = [];

        foreach (AssetController::FILES as $name => $file) {
            $cases[$name] = [$name, $file];
        }

        return $cases;
    }

    #[Test]
    public function the_controller_serves_exactly_the_files_that_are_pinned(): void
    {
        $this->assertEqualsCanonicalizing(array_keys(self::DIGESTS), array_values(AssetController::FILES));
    }

    #[Test]
    #[DataProvider('bundled')]
    public function a_bundled_file_is_byte_for_byte_the_release_that_was_reviewed(string $name, string $file): void
    {
        $contents = file_get_contents(__DIR__ . '/../../resources/dist/' . $file);

        $this->assertNotFalse($contents);
        $this->assertSame(
            self::DIGESTS[$file],
            base64_encode(hash('sha384', $contents, true)),
            "{$file} changed. If that was deliberate, update THIRD_PARTY_NOTICES.md and this digest."
        );
    }

    // ── serving them ───────────────────────────────────────────────────────

    #[Test]
    #[DataProvider('bundled')]
    public function a_bundled_file_is_served_as_javascript_and_cannot_be_sniffed_as_anything_else(string $name, string $file): void
    {
        $response = $this->get("/threat-detection/assets/{$name}");

        $response->assertOk();
        $this->assertStringStartsWith('text/javascript', $response->headers->get('Content-Type'));
        $this->assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        $this->assertStringContainsString('immutable', $response->headers->get('Cache-Control'));
        $this->assertStringContainsString('private', $response->headers->get('Cache-Control'));
    }

    #[Test]
    #[DataProvider('bundled')]
    public function the_served_bytes_are_the_pinned_bytes(string $name, string $file): void
    {
        $body = $this->get("/threat-detection/assets/{$name}")->baseResponse->getFile()->getContent();

        $this->assertSame(self::DIGESTS[$file], base64_encode(hash('sha384', $body, true)));
    }

    /** @return array<string, array{string}> */
    public static function namesThatAreNotBundled(): array
    {
        return [
            'a library that is not bundled' => ['jquery'],
            'the file name instead of the short name' => ['alpine.min.js'],
            'the other file name' => ['chart.umd.min.js'],
            'the composer manifest' => ['composer.json'],
            'a parent directory' => ['..'],
            'a traversal' => ['..%2F..%2Fcomposer.json'],
            'an encoded traversal' => ['%2e%2e%2f%2e%2e%2fcomposer.json'],
            'a traversal after a real name' => ['alpine%2F..%2F..%2Fcomposer.json'],
            'a backslash traversal' => ['..%5C..%5Ccomposer.json'],
            'a null byte' => ['alpine%00.png'],
            'a different case' => ['ALPINE'],
            'a trailing dot' => ['alpine.'],
            'the views directory' => ['views'],
        ];
    }

    #[Test]
    #[DataProvider('namesThatAreNotBundled')]
    public function nothing_but_the_two_bundled_files_can_be_fetched(string $name): void
    {
        $response = $this->get("/threat-detection/assets/{$name}");

        $this->assertContains($response->getStatusCode(), [400, 404], "{$name} answered {$response->getStatusCode()}");
        $this->assertStringNotContainsString('dhanush167/laravel-rampart', (string) $response->getContent());
    }

    // ── the page ───────────────────────────────────────────────────────────

    #[Test]
    public function the_page_loads_its_scripts_from_its_own_origin_with_a_cache_busting_digest(): void
    {
        $html = $this->get('/threat-detection')->assertOk()->getContent();

        preg_match_all('/<script[^>]*\ssrc="([^"]+)"/i', $html, $scripts);

        $this->assertCount(2, $scripts[1]);

        foreach ($scripts[1] as $src) {
            $this->assertMatchesRegularExpression(
                '#^http://localhost/threat-detection/assets/(alpine|chart)\?v=[a-f0-9]{12}$#',
                $src
            );
        }
    }

    /**
     * A URL ending in .js is treated as a static file by PHP's built-in server
     * and by the common nginx rule `location ~* \.js$ { try_files $uri =404; }`:
     * both answer 404 for a file that is not on disk without reaching Laravel.
     * Found by loading the dashboard in a real browser, where the page rendered
     * with no data because neither script arrived.
     */
    #[Test]
    public function the_script_urls_carry_no_file_extension_for_a_static_file_rule_to_catch(): void
    {
        $html = $this->get('/threat-detection')->assertOk()->getContent();

        preg_match_all('/<script[^>]*\ssrc="([^"]+)"/i', $html, $scripts);

        foreach ($scripts[1] as $src) {
            $this->assertDoesNotMatchRegularExpression('#\.(js|mjs|css|map)(\?|$)#i', $src, $src);
        }
    }

    #[Test]
    public function the_page_makes_no_request_to_any_other_origin(): void
    {
        $html = $this->get('/threat-detection')->assertOk()->getContent();

        // Anything that could make the browser fetch: scripts, stylesheets,
        // images, frames, preloads, fonts.
        preg_match_all('/\s(?:src|href)="(https?:)?\/\/([^"\/]+)/i', $html, $external);

        $hosts = array_values(array_unique(array_filter($external[2], fn (string $host) => $host !== 'localhost')));

        $this->assertSame([], $hosts, 'the dashboard reaches out to: ' . implode(', ', $hosts));
        $this->assertStringNotContainsString('cdn.', $html);
        $this->assertStringNotContainsString('jsdelivr', $html);
        $this->assertStringNotContainsString('integrity=', $html, 'a stale CDN tag is still in the layout');
    }

    #[Test]
    public function the_content_security_policy_allows_no_other_origin_to_run_script(): void
    {
        $csp = $this->get('/threat-detection')->assertOk()->headers->get('Content-Security-Policy');

        $this->assertStringContainsString("script-src 'self'", $csp);
        $this->assertDoesNotMatchRegularExpression('#https?://#', $csp, 'the policy names an external host: ' . $csp);
        $this->assertStringContainsString("connect-src 'self'", $csp);
        $this->assertStringContainsString("frame-ancestors 'none'", $csp);
    }

    // ── the gate applies to them too ───────────────────────────────────────

    #[Test]
    #[DataProvider('bundled')]
    public function a_bundled_file_is_not_served_to_someone_the_gate_refuses(string $name, string $file): void
    {
        Gate::define(AuthorizeThreatDetection::VIEW, fn (?Authenticatable $user = null) => false);

        $this->get("/threat-detection/assets/{$name}")->assertForbidden();
    }
}
