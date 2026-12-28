<?php

namespace Dhanush167\ThreatDetection\Http\Middleware;

use Closure;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Gate;
use Symfony\Component\HttpFoundation\Response;

/**
 * Decides who may open the dashboard and use the API, by asking the application's
 * own Gate.
 *
 * Two abilities, because reading the log and changing what it detects are
 * different privileges:
 *
 *  - `viewThreatDetection`   the dashboard and every read endpoint
 *  - `manageThreatDetection` marking a false positive or deleting an exclusion
 *                            rule, either of which switches a detection off
 *
 * The package defines both to allow the `local` environment only, so an install
 * that never defines them denies everyone in production rather than exposing
 * attacker IPs and payloads. Define them in a service provider:
 *
 *     Gate::define('viewThreatDetection', fn (?User $user) => $user?->is_admin);
 *
 * Anything this middleware cannot decide is a refusal: an unknown ability name,
 * a gate that throws, or a user lookup that fails.
 */
class AuthorizeThreatDetection
{
    use LogsQuietly;

    public const VIEW = 'viewThreatDetection';

    public const MANAGE = 'manageThreatDetection';

    /**
     * @param  string  $ability  'view' or 'manage'
     */
    public function handle(Request $request, Closure $next, string $ability = 'view'): Response
    {
        $gate = match ($ability) {
            'view' => self::VIEW,
            'manage' => self::MANAGE,
            default => null,
        };

        if ($gate === null) {
            self::logQuietly('error', "Threat detection: the authorize middleware was given '{$ability}', which is not 'view' or 'manage'. Denying access.");
            abort(403, 'Unauthorized');
        }

        // Before the gate, so a forged request is refused before any
        // authorization work is done on its behalf.
        if ($gate === self::MANAGE) {
            $this->verifyCsrfForSessionWrite($request);
        }

        if (!$this->allows($request, $gate)) {
            abort(403, 'Unauthorized');
        }

        return $next($request);
    }

    private function allows(Request $request, string $gate): bool
    {
        try {
            return Gate::forUser($request->user())->allows($gate);
        } catch (\Throwable $e) {
            self::logQuietly('error', "Threat detection: the '{$gate}' gate could not be evaluated, so access was denied: " . $e->getMessage());

            return false;
        }
    }

    /**
     * Reject a state-changing request that carries a session but no matching
     * CSRF token.
     *
     * Marking a false positive disables a detection for everyone, permanently,
     * and leaves nothing behind that looks like an attack. The REST API sits in
     * Laravel's stateless `api` group, which has no VerifyCsrfToken — correct for
     * bearer tokens, wrong the moment the endpoints are reached with cookies.
     *
     * Only requests that actually carry a session are checked: a browser does
     * not attach a bearer token to a cross-site request, so demanding a CSRF
     * token from token clients would break them and protect no one.
     *
     * Laravel's own VerifyCsrfToken is not delegated to, because it short-circuits
     * while the application is running unit tests, which would make every test of
     * this behaviour vacuous.
     */
    private function verifyCsrfForSessionWrite(Request $request): void
    {
        if (!$request->hasSession() || !$request->session()->isStarted()) {
            return;
        }

        if (in_array($request->getMethod(), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return;
        }

        $expected = (string) $request->session()->token();

        // A session with no token cannot be verified, so it is refused.
        if ($expected === '' || !hash_equals($expected, $this->csrfTokenFrom($request))) {
            abort(419, 'CSRF token mismatch.');
        }
    }

    /**
     * The token the way VerifyCsrfToken reads it: the _token field, the
     * X-CSRF-TOKEN header the dashboard sends, or the encrypted X-XSRF-TOKEN
     * header that axios-style clients send from the cookie of the same name.
     */
    private function csrfTokenFrom(Request $request): string
    {
        $token = $request->input('_token') ?: $request->header('X-CSRF-TOKEN');

        if (is_string($token) && $token !== '') {
            return $token;
        }

        $encrypted = $request->header('X-XSRF-TOKEN');

        if (!is_string($encrypted) || $encrypted === '') {
            return '';
        }

        try {
            $decrypted = Crypt::decrypt($encrypted, false);
        } catch (\Throwable) {
            return '';
        }

        // Laravel prefixes cookie values with an HMAC of the cookie name.
        $decrypted = CookieValuePrefix::remove($decrypted);

        return (string) $decrypted;
    }
}
