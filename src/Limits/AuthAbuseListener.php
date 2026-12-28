<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Events\LoginAbuseDetected;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Firewall\Posture;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

/**
 * Hears Laravel's own login events, and feeds AuthAbuse.
 *
 * This runs inside the application's authentication, between a customer pressing
 * "log in" and the page that follows. If it threw, it would break logins for
 * everyone, which is the one thing a defence of the login must never do. So every
 * handler swallows every error, logs it, and returns.
 *
 * It counts in every mode but `off` (so monitor mode shows what enforcement would
 * lock), and acts only in `enforce`.
 */
final class AuthAbuseListener
{
    use LogsQuietly;

    /*
     * No constructor, deliberately. A dependency that could not be built would
     * fail while the container made this listener, which is before any guard
     * here can catch it, and the exception would surface inside Laravel's
     * authentication as a failed login. Everything is fetched inside guard().
     */

    public function failed(Failed $event): void
    {
        $this->guard(function () use ($event): void {
            [$request, $ip, $mode] = $this->context();
            $abuse = app(AuthAbuse::class);

            if ($request === null || $mode === null || !$abuse->enabled()) {
                return;
            }

            $username = $abuse->username($request, $event->credentials);
            $crossed = $abuse->failure($ip, $abuse->hash($username));

            foreach ($crossed as $kind => $happened) {
                if ($happened) {
                    // On an address shared by everyone behind a proxy the lock is not
                    // enforced (see FirewallMiddleware), so it is not reported as if it were.
                    $this->abuseDetected($kind, $request, $ip, $username, $mode === 'enforce' && !$this->shared($ip));
                }
            }
        });
    }

    public function login(Login $event): void
    {
        $this->guard(function (): void {
            [$request, $ip, $mode] = $this->context();
            $abuse = app(AuthAbuse::class);

            if ($request === null || $mode === null || !$abuse->enabled()) {
                return;
            }

            $abuse->success($ip, $abuse->hash($abuse->username($request)));
        });
    }

    /**
     * @return array{0: Request|null, 1: string, 2: string|null} the request, the client's address, and the posture towards it
     */
    private function context(): array
    {
        $request = request();

        // A login from a queue worker or a console command has no client to count.
        $ip = app(ThreatDetectionService::class)->clientIp($request);

        if ($ip === '') {
            return [null, '', null];
        }

        return [$request, $ip, app(Posture::class)->toward($request, $ip)];
    }

    private function abuseDetected(string $kind, Request $request, string $ip, ?string $username, bool $enforced): void
    {
        $requestId = (string) ($request->attributes->get('threat-detection:request-id') ?? Str::ulid());
        $request->attributes->set('threat-detection:request-id', $requestId);

        // The first two lock the login (and so are `blocked`, or would be). The
        // third locks nobody, and is recorded as what it is.
        [$label, $level, $locks] = match ($kind) {
            'credential_stuffing' => ['Credential Stuffing', 'high', true],
            'distributed' => ['Distributed Login Attack', 'medium', false],
            default => ['Brute Force Login Attempt', 'medium', true],
        };

        $action = !$locks ? 'logged' : ($enforced ? 'blocked' : 'would_block');

        app(ThreatDetectionService::class)->recordFinding($request, $label, $level, 'limits', $action, $kind === 'credential_stuffing' ? 90 : 75);

        try {
            event(new LoginAbuseDetected($kind, $ip, $username, $requestId, $enforced));
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a listener for LoginAbuseDetected failed: ' . $e->getMessage());
        }

        // Stuffing is a strike against the address. The login lock already stops it
        // trying again; repeated stuffing is what earns the ban.
        if ($kind === 'credential_stuffing' && $enforced) {
            app(Escalator::class)->strikeFor($ip, [910053], $requestId);
        }
    }

    /** Whether the address is shared by many clients. Unknown counts as not, as it did before. */
    private function shared(string $ip): bool
    {
        try {
            return app(Escalator::class)->sharedAddress($ip) !== null;
        } catch (\Throwable) {
            return false;
        }
    }

    private function guard(callable $work): void
    {
        try {
            $work();
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: could not count a login event, so it was not counted: ' . $e->getMessage());
        }
    }
}
