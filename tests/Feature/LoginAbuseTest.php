<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Events\LoginAbuseDetected;
use Dhanush167\ThreatDetection\Events\RateLimited;
use Dhanush167\ThreatDetection\Limits\AuthAbuse;
use Dhanush167\ThreatDetection\Support\Pseudonym;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Dhanush167\ThreatDetection\Tests\Security\TestUser;
use Dhanush167\ThreatDetection\Tests\Support\TestAuthUser;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

class LoginAbuseTest extends FirewallTestCase
{
    /** How many times the login controller actually ran. */
    private int $controllerRuns = 0;

    protected function setUp(): void
    {
        parent::setUp();

        config(['threat-detection.limits.auth' => [
            'enabled' => true,
            'paths' => ['login'],
            'methods' => ['POST'],
            'fields' => ['email', 'username'],
            'window' => 900,
            'max_failures' => 3,
            'max_usernames' => 4,
            'max_addresses' => 4,
            'lockout' => 300,
        ]]);

        // What Laravel's guard does: Failed on a wrong password, Login on a right one.
        Route::middleware('threat-detection.firewall')->post('/login', function (Request $request) {
            $this->controllerRuns++;

            if ($request->input('password') === 'right') {
                event(new Login('web', new TestUser, false));

                return 'welcome';
            }

            event(new Failed('web', null, $request->only('email', 'password')));

            return response('bad credentials', 422);
        });

        Route::middleware('threat-detection.firewall')->get('/login', fn () => 'form');
    }

    /** @return array<string, array{0: string}> */
    public static function spellingsOfTheLoginPath(): array
    {
        return ['one letter encoded' => ['/%6cogin'], 'upper-case hex' => ['/%6Cogin'], 'all of it encoded' => ['/%6c%6f%67%69%6e']];
    }

    /** The router decodes the path before matching it, so the lock has to as well. */
    #[Test]
    #[DataProvider('spellingsOfTheLoginPath')]
    public function an_encoded_login_path_does_not_get_around_the_lock(string $path): void
    {
        $post = fn (): int => $this->call('POST', $path, ['email' => 'ann@example.com', 'password' => 'wrong'], [], [], ['REMOTE_ADDR' => self::CLIENT])->getStatusCode();

        $this->assertSame([422, 422, 422, 429, 429], array_map($post, range(1, 5)));
        $this->assertSame(3, $this->controllerRuns, 'the encoded path reaches the login, until it is locked');
        $this->login('ann@example.com')->assertStatus(429);
    }

    private function login(string $email, string $password = 'wrong', string $ip = self::CLIENT): TestResponse
    {
        return $this->call('POST', '/login', ['email' => $email, 'password' => $password], [], [], ['REMOTE_ADDR' => $ip]);
    }

    private function failTimes(string $email, int $times, string $ip = self::CLIENT): void
    {
        for ($i = 0; $i < $times; $i++) {
            $this->login($email, 'wrong', $ip);
        }
    }

    // ── brute force: one address, one username ────────────────────────────

    #[Test]
    public function an_address_that_keeps_failing_for_one_username_is_locked_out_of_it(): void
    {
        $this->failTimes('ann@example.com', 3);
        $this->assertSame(3, $this->controllerRuns);

        $response = $this->login('ann@example.com', 'right');

        $response->assertStatus(429);
        $this->assertSame('300', $response->headers->get('Retry-After'));
        $this->assertSame(3, $this->controllerRuns, 'the controller must not be reached, or the guessing goes on');
    }

    #[Test]
    public function the_lock_is_for_that_username_only(): void
    {
        $this->failTimes('ann@example.com', 3);

        $this->login('bob@example.com', 'right')->assertOk();
    }

    #[Test]
    public function the_lock_is_for_that_address_only(): void
    {
        $this->failTimes('ann@example.com', 3);

        $this->login('ann@example.com', 'right', '203.0.113.99')->assertOk();
    }

    #[Test]
    public function the_username_is_matched_regardless_of_case_and_spacing(): void
    {
        $this->login('Ann@Example.com');
        $this->login(' ann@example.com');
        $this->login('ANN@EXAMPLE.COM ');

        $this->login('ann@example.com', 'right')->assertStatus(429);
    }

    #[Test]
    public function the_lock_ends_by_itself(): void
    {
        $this->failTimes('ann@example.com', 3);
        $this->login('ann@example.com', 'right')->assertStatus(429);

        $this->travel(301)->seconds();

        $this->login('ann@example.com', 'right')->assertOk();
    }

    #[Test]
    public function after_the_lock_ends_one_more_failure_locks_again(): void
    {
        $this->failTimes('ann@example.com', 3);
        $this->travel(301)->seconds();

        $this->login('ann@example.com')->assertStatus(422);   // one more guess is allowed
        $this->login('ann@example.com', 'right')->assertStatus(429);   // and then it is locked again
    }

    #[Test]
    public function an_address_is_not_locked_before_the_limit(): void
    {
        $this->failTimes('ann@example.com', 2);

        $this->login('ann@example.com', 'right')->assertOk();
    }

    #[Test]
    public function only_failures_count_and_a_success_clears_them(): void
    {
        $this->failTimes('ann@example.com', 2);
        $this->login('ann@example.com', 'right')->assertOk();   // typed it right: the two typos are forgiven

        $this->failTimes('ann@example.com', 2);

        $this->login('ann@example.com', 'right')->assertOk();
    }

    #[Test]
    public function a_customer_who_keeps_logging_in_successfully_is_never_counted(): void
    {
        foreach (range(1, 20) as $ignored) {
            $this->login('ann@example.com', 'right')->assertOk();
        }
    }

    #[Test]
    public function brute_force_is_recorded_once_and_announced(): void
    {
        Event::fake([LoginAbuseDetected::class]);

        $this->failTimes('ann@example.com', 5);

        Event::assertDispatchedTimes(LoginAbuseDetected::class, 1);
        Event::assertDispatched(LoginAbuseDetected::class, fn ($e) => $e->kind === 'brute_force' && $e->username === 'ann@example.com' && $e->enforced && $e->ipAddress === self::CLIENT);

        $row = DB::table('threat_logs')->where('type', '[limits] Brute Force Login Attempt')->first();
        $this->assertNotNull($row);
        $this->assertSame('blocked', $row->action_taken);
        $this->assertSame('910052', $row->rule_ids);
    }

    #[Test]
    public function a_locked_attempt_is_recorded_and_announced(): void
    {
        $this->failTimes('ann@example.com', 3);
        Event::fake([RateLimited::class]);

        $this->login('ann@example.com')->assertStatus(429);

        Event::assertDispatched(RateLimited::class, fn ($e) => $e->kind === 'login' && $e->retryAfter === 300 && $e->enforced);
        $this->assertSame('blocked', DB::table('threat_logs')->where('type', '[limits] Login Locked')->value('action_taken'));
    }

    // ── credential stuffing: one address, many usernames ──────────────────

    #[Test]
    public function an_address_failing_for_many_usernames_is_locked_out_of_logging_in_at_all(): void
    {
        foreach (['a', 'b', 'c', 'd'] as $name) {
            $this->login("{$name}@example.com")->assertStatus(422);   // one try each: no pair ever fails twice
        }

        $this->assertSame(4, $this->controllerRuns);

        // A username never tried before, with the right password, from the same address.
        $this->login('zed@example.com', 'right')->assertStatus(429);
        $this->assertSame(4, $this->controllerRuns);

        // Another address is not affected.
        $this->login('zed@example.com', 'right', '203.0.113.99')->assertOk();
    }

    #[Test]
    public function stuffing_is_announced_recorded_as_high_and_is_a_strike_towards_a_ban(): void
    {
        Event::fake([LoginAbuseDetected::class]);

        foreach (['a', 'b', 'c', 'd'] as $name) {
            $this->login("{$name}@example.com");
        }

        Event::assertDispatched(LoginAbuseDetected::class, fn ($e) => $e->kind === 'credential_stuffing');

        $row = DB::table('threat_logs')->where('type', '[limits] Credential Stuffing')->first();
        $this->assertSame('high', $row->threat_level);
        $this->assertSame('blocked', $row->action_taken);
        $this->assertSame(1, (int) Cache::get('threat-detection:counter:strikes:' . self::CLIENT));
    }

    #[Test]
    public function a_customer_who_fails_succeeds_and_fails_again_is_one_username_not_two(): void
    {
        foreach (range(1, 6) as $ignored) {
            $this->login('ann@example.com');
            $this->login('ann@example.com', 'right');
        }

        $this->login('bob@example.com', 'right')->assertOk();
    }

    // ── a distributed attack: many addresses, one username ────────────────

    #[Test]
    public function many_addresses_failing_for_one_account_is_recorded_and_announced_but_locks_nobody(): void
    {
        Event::fake([LoginAbuseDetected::class]);

        foreach (range(1, 4) as $i) {
            $this->login('ann@example.com', 'wrong', "203.0.113.{$i}");
        }

        Event::assertDispatched(LoginAbuseDetected::class, fn ($e) => $e->kind === 'distributed');
        $this->assertSame('logged', DB::table('threat_logs')->where('type', '[limits] Distributed Login Attack')->value('action_taken'));

        // The owner, from yet another address, can still log in.
        $this->login('ann@example.com', 'right', '203.0.113.200')->assertOk();
    }

    // ── what is not counted, and when it is only watched ──────────────────

    #[Test]
    public function in_monitor_mode_failures_are_counted_and_recorded_but_nobody_is_refused(): void
    {
        config(['threat-detection.firewall.mode' => 'monitor']);

        $this->failTimes('ann@example.com', 5);

        $this->login('ann@example.com', 'right')->assertOk();
        $this->assertSame('would_block', DB::table('threat_logs')->where('type', '[limits] Brute Force Login Attempt')->value('action_taken'));
        $this->assertSame('would_block', DB::table('threat_logs')->where('type', '[limits] Login Locked')->value('action_taken'));
    }

    #[Test]
    public function it_can_be_switched_off(): void
    {
        config(['threat-detection.limits.auth.enabled' => false]);

        $this->failTimes('ann@example.com', 8);

        $this->login('ann@example.com', 'right')->assertOk();
    }

    #[Test]
    public function the_firewall_being_off_counts_nothing(): void
    {
        config(['threat-detection.firewall.mode' => 'off']);

        $this->failTimes('ann@example.com', 8);
        config(['threat-detection.firewall.mode' => 'enforce']);

        $this->login('ann@example.com', 'right')->assertOk();
    }

    #[Test]
    public function a_whitelisted_and_a_bypassed_address_are_not_counted_or_locked(): void
    {
        config(['threat-detection.whitelisted_ips' => ['203.0.113.10'], 'threat-detection.firewall.bypass_ips' => ['203.0.113.11']]);

        foreach (['203.0.113.10', '203.0.113.11'] as $ip) {
            $this->failTimes('ann@example.com', 8, $ip);
            $this->login('ann@example.com', 'right', $ip)->assertOk();
        }
    }

    #[Test]
    public function a_whitelisted_address_that_is_inspected_is_counted_but_never_locked(): void
    {
        config(['threat-detection.whitelisted_ips' => [self::CLIENT], 'threat-detection.firewall.whitelist' => 'inspect']);

        $this->failTimes('ann@example.com', 6);

        $this->login('ann@example.com', 'right')->assertOk();
        $this->assertNotNull(DB::table('threat_logs')->where('type', '[limits] Brute Force Login Attempt')->first(), 'it must stay visible');
    }

    #[Test]
    public function only_a_post_to_a_login_path_is_gated(): void
    {
        $this->failTimes('ann@example.com', 3);

        // The form is a GET, and other paths are not logins, whatever the lock says. The locked
        // username is carried in each, so a gate that looked at the wrong thing would refuse them.
        $this->call('GET', '/login', ['email' => 'ann@example.com'], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertOk();
        $this->call('POST', '/p', ['email' => 'ann@example.com'], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertOk();
    }

    #[Test]
    public function the_login_path_is_configurable_and_may_be_a_pattern(): void
    {
        config(['threat-detection.limits.auth.paths' => ['auth/*']]);
        Route::middleware('threat-detection.firewall')->post('/auth/signin', function (Request $request) {
            event(new Failed('web', null, $request->only('email')));

            return response('bad', 422);
        });

        foreach (range(1, 3) as $ignored) {
            $this->call('POST', '/auth/signin', ['email' => 'ann@example.com'], [], [], ['REMOTE_ADDR' => self::CLIENT]);
        }

        $this->call('POST', '/auth/signin', ['email' => 'ann@example.com'], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertStatus(429);
    }

    #[Test]
    public function a_failure_with_no_username_is_counted_under_one_bucket(): void
    {
        foreach (range(1, 3) as $ignored) {
            $this->call('POST', '/login', ['password' => 'wrong'], [], [], ['REMOTE_ADDR' => self::CLIENT]);
        }

        $this->call('POST', '/login', ['password' => 'right'], [], [], ['REMOTE_ADDR' => self::CLIENT])->assertStatus(429);
    }

    #[Test]
    public function a_username_taken_from_the_failed_event_is_preferred_to_the_request(): void
    {
        // A guard that logs in by another field than the request names.
        $request = Request::create('/login', 'POST', [], [], [], ['REMOTE_ADDR' => self::CLIENT]);
        $this->app->instance('request', $request);

        $abuse = app(AuthAbuse::class);

        $this->assertSame('from-credentials@example.com', $abuse->username($request, ['email' => 'From-Credentials@Example.com']));
        $this->assertNull($abuse->username($request));
    }

    #[Test]
    public function usernames_never_reach_the_counter_backend_in_the_clear(): void
    {
        $this->failTimes('secret.person@example.com', 2);

        $store = Cache::getStore();
        $keys = implode(' ', array_keys((new \ReflectionProperty($store, 'storage'))->getValue($store)));

        $this->assertStringContainsString('threat-detection:counter:af:', $keys);
        $this->assertStringNotContainsString('secret.person', $keys);
        $this->assertStringNotContainsString('example.com', $keys);
    }

    #[Test]
    public function the_stored_row_never_contains_the_username(): void
    {
        $this->failTimes('secret.person@example.com', 4);

        foreach (DB::table('threat_logs')->where('type', 'like', '[limits]%')->get() as $row) {
            $this->assertStringNotContainsString('secret.person', json_encode($row), $row->type);
        }
    }

    #[Test]
    public function an_ipv6_client_is_locked_as_a_whole_prefix(): void
    {
        $this->failTimes('ann@example.com', 3, '2606:2800:220:1::1');

        $this->login('ann@example.com', 'right', '2606:2800:220:1:ffff::9')->assertStatus(429);
        $this->login('ann@example.com', 'right', '2606:2800:220:2::1')->assertOk();
    }

    // ── never the reason a login breaks ───────────────────────────────────

    #[Test]
    public function an_error_while_counting_never_breaks_the_login(): void
    {
        Log::spy();
        $this->app->singleton(AuthAbuse::class, fn () => throw new \RuntimeException('tracker bug'));

        $this->login('ann@example.com', 'wrong')->assertStatus(422);

        // The listener also runs when no request is the gate: fire the event on its own.
        event(new Failed('web', null, ['email' => 'ann@example.com']));
        event(new Login('web', new TestUser, false));

        Log::shouldHaveReceived('error')->withArgs(fn ($m) => str_contains($m, 'could not count a login event'))->atLeast()->once();
    }

    #[Test]
    public function a_login_event_outside_a_request_counts_nothing_and_throws_nothing(): void
    {
        $this->app->instance('request', Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '']));

        event(new Failed('web', null, ['email' => 'ann@example.com']));

        $this->assertSame(0, (int) Cache::get('threat-detection:counter:af::' . Pseudonym::of('ann@example.com')));
    }

    #[Test]
    public function with_no_counter_backend_nothing_is_locked(): void
    {
        config(['threat-detection.counters.driver' => 'none']);

        $this->failTimes('ann@example.com', 8);

        $this->login('ann@example.com', 'right')->assertOk();
    }

    // ── unlocking ─────────────────────────────────────────────────────────

    #[Test]
    public function an_operator_can_lift_a_lock_on_an_address_and_username(): void
    {
        $this->failTimes('ann@example.com', 3);
        $this->login('ann@example.com', 'right')->assertStatus(429);

        $this->artisan('threat-detection:unlock', ['--ip' => self::CLIENT, '--user' => 'Ann@Example.com'])
            ->expectsOutputToContain('Lifted the lock')
            ->assertExitCode(0);

        $this->login('ann@example.com', 'right')->assertOk();
    }

    #[Test]
    public function an_operator_can_lift_the_stuffing_lock_on_an_address(): void
    {
        foreach (['a', 'b', 'c', 'd'] as $name) {
            $this->login("{$name}@example.com");
        }

        $this->login('zed@example.com', 'right')->assertStatus(429);

        $this->artisan('threat-detection:unlock', ['--ip' => self::CLIENT])->assertExitCode(0);

        $this->login('zed@example.com', 'right')->assertOk();
    }

    #[Test]
    public function unlocking_something_that_was_never_locked_says_so(): void
    {
        $this->artisan('threat-detection:unlock', ['--ip' => '203.0.113.5', '--user' => 'nobody@example.com'])
            ->expectsOutputToContain('there was no lock to lift')
            ->assertExitCode(0);
    }

    #[Test]
    public function unlocking_needs_to_be_told_whose(): void
    {
        $this->artisan('threat-detection:unlock')->expectsOutputToContain('Say whose lock')->assertExitCode(1);
        $this->artisan('threat-detection:unlock', ['--ip' => 'banana'])->expectsOutputToContain('not an IP address')->assertExitCode(1);

        config(['threat-detection.counters.driver' => 'none']);
        $this->artisan('threat-detection:unlock', ['--ip' => '203.0.113.5'])->expectsOutputToContain('no counter backend')->assertExitCode(1);
    }

    // ── through Laravel's own guard ───────────────────────────────────────

    #[Test]
    public function it_works_through_the_real_authentication_guard(): void
    {
        Schema::create('users', function ($table) {
            $table->id();
            $table->string('email');
            $table->string('password');
        });
        config(['auth.providers.users.model' => TestAuthUser::class, 'auth.providers.users.driver' => 'eloquent']);
        TestAuthUser::create(['email' => 'ann@example.com', 'password' => Hash::make('right')]);

        Route::middleware('threat-detection.firewall')->post('/real-login', function (Request $request) {
            return Auth::guard('web')->attempt($request->only('email', 'password')) ? 'welcome' : response('no', 422);
        });
        config(['threat-detection.limits.auth.paths' => ['real-login']]);

        $post = fn (string $password) => $this->call('POST', '/real-login', ['email' => 'ann@example.com', 'password' => $password], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        $post('nope')->assertStatus(422);
        $post('nope')->assertStatus(422);
        $post('nope')->assertStatus(422);

        // Locked, so even the right password does not get through.
        $post('right')->assertStatus(429);

        $this->travel(301)->seconds();
        $post('right')->assertOk()->assertSee('welcome');
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    #[Test]
    public function a_username_in_a_counter_key_cannot_be_recovered_without_the_application_key(): void
    {
        $abuse = $this->app->make(AuthAbuse::class);

        $this->assertNotSame(substr(sha1('ann@example.com'), 0, 20), $abuse->hash('ann@example.com'), 'a plain hash of an email can be reversed from a list of emails');

        $keyed = $abuse->hash('ann@example.com');
        config(['app.key' => 'base64:' . base64_encode(str_repeat('z', 32))]);

        $this->assertNotSame($keyed, $abuse->hash('ann@example.com'), 'the hash does not depend on the application key');
        $this->assertSame($abuse->hash('ann@example.com'), $abuse->hash('ann@example.com'));
    }
}
