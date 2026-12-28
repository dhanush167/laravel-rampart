<?php

namespace Dhanush167\ThreatDetection\Tests;

use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;

/**
 * A site as the install guide sets it up: FirewallMiddleware is global, the mode is
 * monitor, the pages are behind the `web` group, and people really log in.
 */
abstract class MonitoredSiteTestCase extends FirewallTestCase
{
    /** What Chrome sends over HTTPS. */
    protected const BROWSER = [
        'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36',
        'HTTP_ACCEPT' => 'text/html,application/xhtml+xml',
        'HTTP_SEC_FETCH_SITE' => 'same-origin',
        'HTTP_SEC_FETCH_MODE' => 'navigate',
        'HTTP_SEC_FETCH_DEST' => 'document',
    ];

    /** A script that says it is Chrome. */
    protected const SCRIPT = [
        'HTTP_USER_AGENT' => self::BROWSER['HTTP_USER_AGENT'],
        'HTTP_ACCEPT' => '*/*',
    ];

    protected const XSS = '<script>alert(1)</script>';

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('app.key', 'base64:' . base64_encode(str_repeat('k', 32)));
        $app['config']->set('app.url', 'https://shop.test');
        $app['config']->set('session.driver', 'database');
        $app['config']->set('session.lifetime', 60 * 24 * 30);
        $app['config']->set('auth.providers.users', ['driver' => 'database', 'table' => 'users']);
        $app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
        $app['config']->set('auth.guards.app', ['driver' => 'test-token']);
    }

    protected function setUp(): void
    {
        parent::setUp();

        (require __DIR__ . '/../database/migrations/create_threat_stats_minute_table.php.stub')->up();

        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('password');
            $table->rememberToken();
        });
        Schema::create('sessions', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->foreignId('user_id')->nullable();
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->longText('payload');
            $table->integer('last_activity');
        });

        DB::table('users')->insert([['id' => 3, 'password' => 'x'], ['id' => 7, 'password' => 'x']]);

        config(['threat-detection.firewall.mode' => 'monitor', 'threat-detection.skip_paths' => []]);

        Auth::viaRequest('test-token', fn (Request $request) => $request->bearerToken() === 'phone' ? new GenericUser(['id' => 9]) : null);

        $this->app->make(Kernel::class)->pushMiddleware(FirewallMiddleware::class);

        Route::middleware('web')->group(function () {
            Route::get('/', fn () => 'home');
            Route::get('/search', fn () => 'results');
            Route::get('/posts/{post}', fn () => 'post');
            Route::post('/contact', fn () => 'thank you');
            Route::post('/admin/posts/{post}', fn () => 'saved')->middleware('auth')->name('admin.posts.update');
            Route::post('/sign-in/{guard}/{id}', function (string $guard, int $id) {
                Auth::guard($guard)->loginUsingId($id);

                return 'welcome';
            });
        });
        Route::post('/api/orders', fn () => 'ok')->middleware('auth:app');
        Route::post('/webhooks/payments', fn () => 'ok');

        Carbon::setTestNow('2026-06-01 09:00:00');
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /**
     * One request, as PHP-FPM serves it: what the last one left on the guard and in
     * the session store is gone, and only the cookies say who it is.
     *
     * @param  array<string, string>  $headers
     * @param  array<string, mixed>  $data  sent as a form when there is any
     * @param  array<string, string>  $cookies
     */
    protected function visit(string $uri, array $headers = self::SCRIPT, string $ip = self::CLIENT, array $data = [], array $cookies = []): TestResponse
    {
        $this->app['auth']->forgetGuards();
        $this->app['session']->forgetDrivers();
        $this->app->forgetInstance('session.store');

        return $this->call($data === [] ? 'GET' : 'POST', 'https://shop.test' . $uri, $data, $cookies, [], ['REMOTE_ADDR' => $ip] + $headers);
    }

    /** @return array<string, string> the cookies of somebody who has just logged in */
    protected function login(int $id = 3, string $guard = 'web'): array
    {
        $cookies = [];

        foreach ($this->visit("/sign-in/{$guard}/{$id}", self::BROWSER, data: ['remember' => 'yes'])->assertOk()->headers->getCookies() as $cookie) {
            $cookies[$cookie->getName()] = (string) $cookie->getValue();
        }

        return $cookies;
    }

    protected function on(string $moment): static
    {
        Carbon::setTestNow($moment);

        return $this;
    }
}
