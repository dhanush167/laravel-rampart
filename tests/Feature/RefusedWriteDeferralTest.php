<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Dhanush167\ThreatDetection\Tests\Security\TestUser;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

/**
 * A high-severity detection is written before the application runs, because the
 * application might kill the process and the evidence with it. A refused request
 * never reaches the application, so its row waits until after the response: an
 * attacker sending attacks must not make every refusal wait for an INSERT.
 */
class RefusedWriteDeferralTest extends FirewallTestCase
{
    private function handle(string $mode): Response
    {
        config(['threat-detection.firewall.mode' => $mode]);
        $request = Request::create('/search?q=' . urlencode(self::UNION), 'GET', [], [], [], ['REMOTE_ADDR' => self::CLIENT]);

        return $this->app->make(FirewallMiddleware::class)->handle($request, fn () => new Response('OK', 200));
    }

    #[Test]
    public function a_refused_request_is_answered_before_its_row_is_written(): void
    {
        $this->assertSame(403, $this->handle('enforce')->getStatusCode());
        $this->assertSame(0, DB::table('threat_logs')->count(), 'the refusal waited for the database');

        $this->app->terminate();

        $this->assertSame('blocked', DB::table('threat_logs')->value('action_taken'));
    }

    #[Test]
    public function a_high_severity_request_that_reaches_the_application_is_still_written_first(): void
    {
        $this->assertSame(200, $this->handle('monitor')->getStatusCode());

        $this->assertGreaterThan(0, DB::table('threat_logs')->count(), 'a request that reaches the application was deferred, and a process-killing one would lose its row');
    }

    #[Test]
    public function a_refused_request_does_not_touch_the_database_before_it_is_answered(): void
    {
        // One refusal first, from elsewhere: the ban list and the exclusion rules are
        // read from the database once and then from the cache, as on a live server.
        config(['threat-detection.firewall.mode' => 'enforce']);
        $this->app->make(FirewallMiddleware::class)->handle(
            Request::create('/search?q=' . urlencode(self::UNION), 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.200']),
            fn () => new Response('OK', 200)
        );
        $this->app->terminate();
        BanStore::flushCaches();
        DB::table('threat_logs')->delete();
        // What a new PHP-FPM request starts with: nothing remembered about the table.
        ThreatRecorder::flushCaches();

        DB::flushQueryLog();
        DB::enableQueryLog();

        $this->assertSame(403, $this->handle('enforce')->getStatusCode());

        // Asking whether the table has the rule columns opened a connection on
        // every refusal, although the write itself waited.
        $this->assertSame([], DB::getQueryLog(), 'the database was queried before the refusal went out');

        $this->app->terminate();

        $this->assertNotNull(DB::table('threat_logs')->value('rule_ids'), 'the rule columns were not written');
    }

    #[Test]
    public function the_log_line_is_written_with_the_row_not_before_the_response(): void
    {
        $lines = [];
        Event::listen(MessageLogged::class, function ($event) use (&$lines) {
            if (str_contains($event->message, 'Threat Detected')) {
                $lines[] = $event->message;
            }
        });

        $this->handle('enforce');

        $this->assertSame([], $lines, 'a log line was written before the refusal went out');

        $this->app->terminate();

        $this->assertCount(DB::table('threat_logs')->count(), $lines);
        $this->assertNotEmpty($lines);
    }

    #[Test]
    public function a_row_written_at_once_has_its_log_line_at_once(): void
    {
        Log::spy();

        $this->handle('monitor');

        Log::shouldHaveReceived('warning')->withArgs(fn ($m) => str_contains($m, 'Threat Detected'))->atLeast()->once();
    }

    #[Test]
    public function the_session_guard_is_not_built_just_to_find_nobody(): void
    {
        $this->handle('enforce');
        $this->app->terminate();

        $this->assertFalse(Auth::hasResolvedGuards(), 'the guard was built before any session existed');
        $this->assertNull(DB::table('threat_logs')->value('user_id'));
    }

    #[Test]
    public function a_user_already_signed_in_is_still_recorded(): void
    {
        // As actingAs or onceBasic leave it: a user on the guard, no session started.
        Auth::setUser(new TestUser);

        $this->handle('enforce');
        $this->app->terminate();

        $this->assertSame('1', (string) DB::table('threat_logs')->value('user_id'));
    }
}
