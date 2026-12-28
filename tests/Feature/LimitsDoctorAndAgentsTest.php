<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class LimitsDoctorAndAgentsTest extends FirewallTestCase
{
    // ── the doctor ────────────────────────────────────────────────────────

    /** Registered the way an application does it, so the doctor has nothing else to object to. */
    private function registerFirewall(): void
    {
        $this->app->make(Kernel::class)->pushMiddleware(FirewallMiddleware::class);
    }

    #[Test]
    public function the_doctor_summarises_what_is_switched_on(): void
    {
        $this->registerFirewall();
        config(['threat-detection.limits.policies' => ['api' => ['limit' => 5, 'per' => 60]]]);
        Route::post('/login', fn () => 'x');

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('1 rate-limit policy, login protection on, scanner detection on')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_says_when_a_login_path_matches_no_post_route(): void
    {
        $this->registerFirewall();
        config(['threat-detection.limits.auth.paths' => ['signin', 'api/login']]);
        Route::post('/api/login', fn () => 'x');

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('Login protection watches signin but no POST route matches')
            ->assertExitCode(0);
    }

    #[Test]
    public function a_get_only_login_route_is_not_a_login_the_protection_can_see(): void
    {
        $this->registerFirewall();
        config(['threat-detection.limits.auth.paths' => ['signin']]);
        Route::get('/signin', fn () => 'form');

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('no POST route matches')
            ->assertExitCode(0);
    }

    #[Test]
    public function a_login_path_that_is_a_pattern_is_matched_against_the_routes(): void
    {
        $this->registerFirewall();
        config(['threat-detection.limits.auth.paths' => ['auth/*']]);
        Route::post('/auth/signin', fn () => 'x');

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('no POST route matches')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_names_a_policy_that_will_be_skipped(): void
    {
        $this->registerFirewall();
        config(['threat-detection.limits.policies' => ['broken' => ['per' => 60], 'api' => ['limit' => 5, 'per' => 60]]]);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain("policy 'broken' needs a whole 'limit'")
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_warns_that_limits_count_nothing_without_a_counter_backend(): void
    {
        $this->registerFirewall();
        config(['threat-detection.counters.driver' => 'none']);

        $this->artisan('threat-detection:doctor')
            ->expectsOutputToContain('rate limits, login protection and scanner detection count nothing')
            ->assertExitCode(0);
    }

    #[Test]
    public function the_doctor_is_silent_about_limits_when_the_firewall_is_off(): void
    {
        config(['threat-detection.firewall.mode' => 'off']);

        $this->artisan('threat-detection:doctor')
            ->doesntExpectOutputToContain('rate-limit polic')
            ->assertExitCode(0);
    }

    // ── a User-Agent is not enough to refuse a request ────────────────────

    /** @return array<string, array{0: string}> */
    public static function clientsThatAreNotAttacks(): array
    {
        return [
            'curl' => ['curl/8.4.0'],
            'python requests' => ['python-requests/2.31.0'],
            'go http client' => ['Go-http-client/2.0'],
            'a headless browser' => ['Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/120.0.0.0 Safari/537.36'],
            'headless and automation together' => ['Mozilla/5.0 HeadlessChrome/120 Selenium Puppeteer Playwright'],
            'a scripted client that also looks like three bots' => ['curl/8 python-requests/2 wget/1.21 Go-http-client/1.1'],
            'an ai crawler' => ['Mozilla/5.0 (compatible; GPTBot/1.0)'],
            'a seo tool' => ['Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)'],
        ];
    }

    #[Test]
    #[DataProvider('clientsThatAreNotAttacks')]
    public function a_scripted_headless_or_crawler_client_is_served_though_it_is_recorded(string $agent): void
    {
        $this->call('GET', '/p?q=hello', [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_USER_AGENT' => $agent])->assertOk();
    }

    #[Test]
    public function but_it_is_still_recorded_and_scored(): void
    {
        $this->call('GET', '/p?q=hello', [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_USER_AGENT' => 'Mozilla/5.0 HeadlessChrome Selenium']);

        $row = DB::table('threat_logs')->where('type', 'like', '[user-agent]%')->first();

        $this->assertNotNull($row);
        $this->assertGreaterThan(0, (int) $row->anomaly_score);
    }

    #[Test]
    public function a_scripted_client_is_refused_when_it_also_carries_an_attack(): void
    {
        $this->call('GET', '/p?q=' . urlencode('../../../../etc/passwd'), [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_USER_AGENT' => 'curl/8.4.0'])
            ->assertForbidden();
    }

    #[Test]
    public function a_declared_attack_tool_is_refused_on_its_own(): void
    {
        $this->call('GET', '/p?q=hello', [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_USER_AGENT' => 'sqlmap/1.7.2#stable (https://sqlmap.org)'])
            ->assertForbidden();
    }

    #[Test]
    public function an_attack_tool_whose_address_is_bypassed_is_served(): void
    {
        config(['threat-detection.firewall.bypass_ips' => [self::CLIENT]]);

        $this->call('GET', '/p?q=hello', [], [], [], ['REMOTE_ADDR' => self::CLIENT, 'HTTP_USER_AGENT' => 'Nessus'])->assertOk();
    }
}
