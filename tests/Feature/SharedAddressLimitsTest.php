<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Events\LoginAbuseDetected;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Stats\TrafficStats;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Dhanush167\ThreatDetection\Tests\Security\TestUser;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;

/**
 * Behind a load balancer that is not a trusted proxy, every visitor arrives from
 * the balancer's private address. Bans already refuse to act on such an address;
 * a per-address rate limit or login lock on it would refuse everybody instead.
 */
class SharedAddressLimitsTest extends FirewallTestCase
{
    private const BALANCER = '10.0.0.5';

    /** One of Cloudflare's edge addresses, seen as the client when Cloudflare's header could not be used. */
    private const EDGE = '173.245.48.1';

    private function visit(string $ip, string $query = 'q=hello'): int
    {
        return $this->call('GET', "/p?{$query}", [], [], [], ['REMOTE_ADDR' => $ip])->getStatusCode();
    }

    private function perAddress(int $limit = 2): void
    {
        config(['threat-detection.limits.policies' => ['site' => ['limit' => $limit, 'per' => 60, 'by' => 'ip']]]);
    }

    #[Test]
    public function a_per_address_limit_does_not_refuse_everybody_behind_a_private_proxy(): void
    {
        $this->perAddress();

        $statuses = array_map(fn () => $this->visit(self::BALANCER), range(1, 5));

        $this->assertSame([200, 200, 200, 200, 200], $statuses);
        $this->assertSame('would_block', DB::table('threat_logs')->where('type', 'like', '%Rate Limit%')->value('action_taken'), 'the breach was not recorded');
    }

    #[Test]
    public function nor_behind_a_cloudflare_edge_address(): void
    {
        $this->perAddress();

        $this->assertSame([200, 200, 200, 200], array_map(fn () => $this->visit(self::EDGE), range(1, 4)));
    }

    #[Test]
    public function a_public_address_is_still_limited(): void
    {
        $this->perAddress();

        $this->assertSame([200, 200, 429], array_map(fn () => $this->visit(self::CLIENT), range(1, 3)));
    }

    #[Test]
    public function an_intranet_application_can_say_its_private_addresses_are_clients(): void
    {
        $this->perAddress();
        config(['threat-detection.firewall.bans.allow_private' => true]);

        $this->assertSame([200, 200, 429], array_map(fn () => $this->visit(self::BALANCER), range(1, 3)));
    }

    #[Test]
    public function a_limit_that_does_not_count_by_address_is_still_enforced_behind_a_proxy(): void
    {
        config(['threat-detection.limits.policies' => [
            'site' => ['limit' => 1, 'per' => 60, 'by' => 'ip'],
            'reset' => ['limit' => 2, 'per' => 60, 'by' => 'field:email'],
        ]]);

        $statuses = array_map(fn () => $this->visit(self::BALANCER, 'email=ann@example.test'), range(1, 3));

        $this->assertSame([200, 200, 429], $statuses, 'a per-address breach hid a per-field one that applies');
    }

    #[Test]
    public function the_reason_is_logged_once_in_words_an_operator_can_act_on(): void
    {
        $this->perAddress(1);
        Log::spy();

        foreach (range(1, 4) as $i) {
            $this->visit(self::BALANCER);
        }

        Log::shouldHaveReceived('warning')->withArgs(fn (string $m) => str_contains($m, 'not enforced') && str_contains($m, 'TrustProxies'))->once();
    }

    #[Test]
    public function the_dashboard_counts_it_as_would_block_not_limited(): void
    {
        $this->perAddress(1);
        (require __DIR__ . '/../../database/migrations/create_threat_stats_minute_table.php.stub')->up();

        $this->visit(self::BALANCER);
        $this->visit(self::BALANCER);

        $minute = intdiv(now()->getTimestamp(), 60);
        $counters = CounterStoreFactory::resolve();

        $this->assertSame(1, $counters->get(TrafficStats::key($minute, 'would_block')));
        $this->assertSame(0, $counters->get(TrafficStats::key($minute, 'limited')));
    }

    #[Test]
    public function the_route_middleware_leaves_a_shared_address_alone_too(): void
    {
        config(['threat-detection.limits.policies' => ['api' => ['limit' => 1, 'per' => 60, 'by' => 'ip']]]);
        Route::middleware('threat-detection.limit:api')->get('/limited-only', fn () => 'ok');

        $statuses = array_map(fn () => $this->call('GET', '/limited-only', [], [], [], ['REMOTE_ADDR' => self::BALANCER])->getStatusCode(), range(1, 3));
        $public = array_map(fn () => $this->call('GET', '/limited-only', [], [], [], ['REMOTE_ADDR' => self::CLIENT])->getStatusCode(), range(1, 2));

        $this->assertSame([200, 200, 200], $statuses);
        $this->assertSame([200, 429], $public);
    }

    #[Test]
    public function if_the_check_itself_fails_limits_work_as_they_did_rather_than_failing_open(): void
    {
        $this->perAddress(1);
        $this->app->singleton(Escalator::class, fn () => throw new \RuntimeException('escalator bug'));

        $this->assertSame([200, 429], array_map(fn () => $this->visit(self::CLIENT), range(1, 2)));
    }

    // ── the login lock ─────────────────────────────────────────────────────

    private function loginRoute(): void
    {
        config(['threat-detection.limits.auth' => [
            'enabled' => true, 'paths' => ['login'], 'methods' => ['POST'], 'fields' => ['email'],
            'window' => 900, 'max_failures' => 3, 'max_usernames' => 3, 'max_addresses' => 50, 'lockout' => 300,
        ]]);

        Route::middleware('threat-detection.firewall')->post('/login', function (Request $request) {
            if ($request->input('password') === 'right') {
                event(new Login('web', new TestUser, false));

                return 'welcome';
            }

            event(new Failed('web', null, $request->only('email', 'password')));

            return response('bad credentials', 422);
        });
    }

    private function login(string $email, string $password, string $ip): int
    {
        return $this->call('POST', '/login', ['email' => $email, 'password' => $password], [], [], ['REMOTE_ADDR' => $ip])->getStatusCode();
    }

    #[Test]
    public function many_people_failing_behind_one_proxy_do_not_lock_everyone_out_of_logging_in(): void
    {
        $this->loginRoute();

        foreach (['a', 'b', 'c', 'd', 'e'] as $person) {
            $this->login("{$person}@example.test", 'wrong', self::BALANCER);
        }

        $this->assertSame(200, $this->login('f@example.test', 'right', self::BALANCER), 'a customer was locked out by other people\'s typos');
    }

    #[Test]
    public function someone_cannot_lock_another_person_out_through_a_shared_address(): void
    {
        $this->loginRoute();

        foreach (range(1, 5) as $i) {
            $this->login('victim@example.test', 'wrong', self::BALANCER);
        }

        $this->assertSame(200, $this->login('victim@example.test', 'right', self::BALANCER));
    }

    #[Test]
    public function the_attack_is_still_reported_and_said_not_to_be_enforced(): void
    {
        $this->loginRoute();
        Event::fake([LoginAbuseDetected::class]);

        foreach (['a', 'b', 'c'] as $person) {
            $this->login("{$person}@example.test", 'wrong', self::BALANCER);
        }

        Event::assertDispatched(LoginAbuseDetected::class, fn (LoginAbuseDetected $e) => $e->kind === 'credential_stuffing' && $e->enforced === false);
        $this->assertSame('would_block', DB::table('threat_logs')->where('type', 'like', '%Credential Stuffing%')->value('action_taken'));
    }

    #[Test]
    public function a_public_address_is_still_locked(): void
    {
        $this->loginRoute();

        foreach (['a', 'b', 'c'] as $person) {
            $this->login("{$person}@example.test", 'wrong', self::CLIENT);
        }

        $this->assertSame(429, $this->login('d@example.test', 'right', self::CLIENT));
    }
}
