<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Dhanush167\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use Dhanush167\ThreatDetection\Jobs\NameThreatLogUser;
use Dhanush167\ThreatDetection\Jobs\StoreThreatLog;
use Dhanush167\ThreatDetection\Tests\MonitoredSiteTestCase;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Bus;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;

/**
 * The global firewall runs before the session is started, so its rows never said
 * who was signed in: on the install the guide recommends, `user_id` was always
 * empty. It is filled in once the application has answered.
 */
class SignedInVisitorTest extends MonitoredSiteTestCase
{
    /** @return array<int, string|null> the user on each row, oldest first */
    private function users(): array
    {
        return array_map(fn (object $row) => $row->user_id === null ? null : (string) $row->user_id, $this->rows());
    }

    #[Test]
    public function a_serious_detection_says_who_was_signed_in(): void
    {
        // Written before the application runs, when nobody can be known yet.
        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $this->login(3))->assertOk();

        $this->assertNotEmpty($this->rows());
        $this->assertSame(['3'], array_values(array_unique($this->users())));
    }

    #[Test]
    public function so_does_a_lesser_one_that_is_written_after_the_response(): void
    {
        $this->visit('/search?file=' . urlencode('../../../reports'), self::BROWSER, cookies: $this->login(7))->assertOk();

        $this->assertSame(['medium'], array_values(array_unique(array_column($this->rows(), 'threat_level'))));
        $this->assertSame(['7'], array_values(array_unique($this->users())));
    }

    #[Test]
    public function a_visitor_who_is_not_signed_in_is_nobody(): void
    {
        $this->visit('/search?q=' . urlencode(self::XSS), self::BROWSER)->assertOk();

        $this->assertSame([null], array_values(array_unique($this->users())));
    }

    #[Test]
    public function a_user_of_another_guard_is_found_in_the_session(): void
    {
        $this->visit('/search?q=' . urlencode(self::XSS), self::BROWSER, cookies: $this->login(7, 'admin'))->assertOk();

        $this->assertSame(['7'], array_values(array_unique($this->users())));
    }

    #[Test]
    public function a_user_the_application_knows_by_a_token_is_named_too(): void
    {
        $this->visit('/api/orders', self::SCRIPT + ['HTTP_AUTHORIZATION' => 'Bearer phone'], data: ['note' => self::XSS])->assertOk();

        $this->assertSame(['9'], array_values(array_unique($this->users())));
    }

    #[Test]
    public function nobody_is_loaded_from_the_database_to_find_out(): void
    {
        $cookies = $this->login(3);
        DB::flushQueryLog();
        DB::enableQueryLog();

        // A page that does not ask who is signed in.
        $this->visit('/search?q=' . urlencode(self::XSS), self::BROWSER, cookies: $cookies)->assertOk();

        $this->assertSame(['3'], array_values(array_unique($this->users())));
        $this->assertSame([], array_values(array_filter(array_column(DB::getQueryLog(), 'query'), fn (string $sql) => str_contains($sql, '"users"'))));
    }

    #[Test]
    public function a_clean_request_costs_nothing_more(): void
    {
        $cookies = $this->login(3);
        DB::flushQueryLog();
        DB::enableQueryLog();

        $this->visit('/search?q=shoes', self::BROWSER, cookies: $cookies)->assertOk();

        $this->assertSame([], array_values(array_filter(array_column(DB::getQueryLog(), 'query'), fn (string $sql) => str_contains($sql, 'threat_'))));
    }

    #[Test]
    public function somebody_known_when_it_was_found_is_not_replaced(): void
    {
        // Behind the login, as route middleware, the firewall knows it at once.
        $this->app->make(Kernel::class)->setGlobalMiddleware([]);
        Route::middleware(['web', 'auth', 'threat-detection.firewall'])->post('/switch', function () {
            Auth::loginUsingId(7);

            return 'ok';
        });

        $this->visit('/switch', self::BROWSER, data: ['q' => self::XSS], cookies: $this->login(3))->assertOk();

        $this->assertNotEmpty($this->rows());
        $this->assertSame(['3'], array_values(array_unique(array_map('strval', array_column($this->rows(), 'user_id')))));
    }

    #[Test]
    public function only_the_rows_of_that_request_are_touched(): void
    {
        $this->visit('/search?q=' . urlencode(self::UNION), self::BROWSER, '198.51.100.7')->assertOk();
        $before = count($this->rows());

        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $this->login(3))->assertOk();

        $this->assertSame(array_fill(0, $before, null), array_slice($this->users(), 0, $before));
        $this->assertSame(['3'], array_values(array_unique(array_slice($this->users(), $before))));
    }

    #[Test]
    public function a_refused_request_stays_without_a_name(): void
    {
        $cookies = $this->login(3);
        config(['threat-detection.firewall.mode' => 'enforce']);

        // It never gets as far as the session. Guessing would name the wrong person.
        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $cookies)->assertForbidden();

        $this->assertNotEmpty($this->rows());
        $this->assertSame([null], array_values(array_unique($this->users())));
    }

    #[Test]
    public function with_the_queue_on_the_name_waits_behind_the_rows(): void
    {
        $cookies = $this->login(3);
        config([
            'threat-detection.queue.enabled' => true,
            'threat-detection.queue.connection' => 'redis',
            'threat-detection.queue.queue' => 'security',
        ]);
        Bus::fake([StoreThreatLog::class, NameThreatLogUser::class]);

        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $cookies)->assertOk();

        $stored = null;
        Bus::assertDispatched(StoreThreatLog::class, function (StoreThreatLog $job) use (&$stored) {
            $stored = $job;

            return $job->queue === 'security' && $job->connection === 'redis' && $job->delay === null;
        });
        Bus::assertDispatched(NameThreatLogUser::class, function (NameThreatLogUser $job) use ($stored) {
            $this->assertSame([], $this->rows());

            $stored->handle();
            $job->handle();

            return $job->queue === 'security' && $job->connection === 'redis' && $job->delay >= 30;
        });

        $this->assertSame(['3'], array_values(array_unique($this->users())));
    }

    #[Test]
    public function a_failure_to_name_somebody_is_not_the_visitors_problem(): void
    {
        $cookies = $this->login(3);
        $this->app->bind(ThreatRecorder::class, fn () => throw new \RuntimeException('no recorder today'));

        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $cookies)->assertOk()->assertSee('saved');

        $this->assertNotEmpty($this->rows(), 'the detection itself was lost');
        $this->assertSame([null], array_values(array_unique($this->users())));
    }

    #[Test]
    public function a_guard_that_fails_costs_neither_the_response_nor_the_row(): void
    {
        $guard = \Mockery::mock(Guard::class);
        $guard->shouldReceive('hasUser')->once()->andThrow(new \RuntimeException('the user service is down'));
        $guard->shouldReceive('id')->andReturnNull();   // Laravel's own session table asks for it

        Route::middleware('web')->get('/broken', function () use ($guard) {
            Auth::extend('failing', fn () => $guard);
            config(['auth.guards.failing' => ['driver' => 'failing']]);
            Auth::shouldUse('failing');

            return 'fine';
        });

        $this->visit('/broken?q=' . urlencode(self::XSS), self::BROWSER)->assertOk()->assertSee('fine');

        $this->assertNotEmpty($this->rows());
        $this->assertSame([null], array_values(array_unique($this->users())));
    }

    #[Test]
    public function a_table_from_before_the_rule_columns_is_left_as_it_is(): void
    {
        $cookies = $this->login(3);
        Schema::drop('threat_logs');
        $this->createThreatLogsTable();
        ThreatRecorder::flushCaches();

        // Without a request id there is no telling which rows are this request's.
        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $cookies)->assertOk();

        $this->assertNotEmpty($this->rows());
        $this->assertSame([null], array_values(array_unique($this->users())));
    }

    #[Test]
    public function in_a_process_that_lives_on_it_is_done_once(): void
    {
        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $this->login(3))->assertOk();
        DB::table('threat_logs')->update(['user_id' => null]);

        // The framework keeps its terminating callbacks, so each later request runs them all again.
        $this->app->terminate();

        $this->assertSame([null], array_values(array_unique($this->users())));
    }

    #[Test]
    public function the_passive_middleware_is_as_it_was(): void
    {
        $kernel = $this->app->make(Kernel::class);
        $kernel->setGlobalMiddleware([ThreatDetectionMiddleware::class]);

        $this->visit('/admin/posts/5', self::BROWSER, data: ['body' => self::XSS], cookies: $this->login(3))->assertOk();

        $this->assertSame(['logged'], array_values(array_unique(array_column($this->rows(), 'action_taken'))));
        $this->assertSame([null], array_values(array_unique($this->users())));
    }
}
