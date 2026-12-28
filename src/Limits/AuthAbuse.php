<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Counters\CounterStore;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\PathMatcher;
use Dhanush167\ThreatDetection\Support\Pseudonym;
use Illuminate\Http\Request;

/**
 * Counting failed logins, and deciding when guessing has become an attack.
 *
 * Three different attacks leave three different marks, and a defence that only
 * counts failures per address catches one of them:
 *
 *  - *Brute force*: one address, one username, many passwords. Counted per
 *    (address, username). The answer is to stop that address trying that
 *    username for a while.
 *  - *Credential stuffing*: one address, a list of usernames, one password each.
 *    No single (address, username) pair fails twice, so the pair count never
 *    moves. Counted as the number of *different usernames* an address has
 *    failed for. The answer is to stop that address trying logins at all.
 *  - *A distributed attack on one account*: many addresses, one username. Counted
 *    as the number of different addresses that have failed for it. There is no
 *    answer that does not also let an attacker lock the owner out of their own
 *    account, so this one is recorded and announced, and nobody is locked.
 *
 * Only failures count. A customer who types the right password is never a mark
 * against anyone, and a success clears that customer's failures.
 *
 * Usernames are hashed before they touch the counter backend.
 */
final class AuthAbuse
{
    public function enabled(): bool
    {
        return filter_var(config('threat-detection.limits.auth.enabled', true), FILTER_VALIDATE_BOOLEAN);
    }

    /** Whether this request is an attempt to log in, by its method and path. */
    public function isLoginAttempt(Request $request): bool
    {
        $methods = array_map('strtoupper', array_filter((array) config('threat-detection.limits.auth.methods', ['POST']), 'is_string'));

        if (!in_array($request->getMethod(), $methods === [] ? ['POST'] : $methods, true)) {
            return false;
        }

        return PathMatcher::matches((array) config('threat-detection.limits.auth.paths', ['login']), $request->path());
    }

    /**
     * The username a login names, lower-cased and trimmed, or null when the
     * request does not carry one under any of the configured fields.
     *
     * @param  array<string, mixed>|null  $credentials  what the Failed event carries, tried before the request
     */
    public function username(Request $request, ?array $credentials = null): ?string
    {
        foreach ((array) config('threat-detection.limits.auth.fields', ['email', 'username', 'login']) as $field) {
            if (!is_string($field)) {
                continue;
            }

            $value = $credentials[$field] ?? $request->input($field);

            if (is_scalar($value) && trim((string) $value) !== '') {
                return strtolower(trim((string) $value));
            }
        }

        return null;
    }

    public function hash(?string $username): string
    {
        return $username === null ? '-' : Pseudonym::of($username);
    }

    /**
     * Seconds the client is locked out of logging in for, or null when it is not.
     */
    public function lockedFor(string $ip, string $userHash): ?int
    {
        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null) {
            return null;
        }

        $actor = ClientIpResolver::actorKey($ip);

        if ($counters->get("alock:{$actor}:{$userHash}") > 0 || $counters->get("alock-ip:{$actor}") > 0) {
            return $this->setting('lockout', 300, 1);
        }

        return null;
    }

    /**
     * Count a failed login. Returns which thresholds this failure was the one to
     * cross, each of which is true once per window and not on every failure
     * after it.
     *
     * @return array{brute_force: bool, credential_stuffing: bool, distributed: bool}
     */
    public function failure(string $ip, string $userHash): array
    {
        $crossed = ['brute_force' => false, 'credential_stuffing' => false, 'distributed' => false];
        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null) {
            return $crossed;
        }

        $actor = ClientIpResolver::actorKey($ip);
        $window = $this->setting('window', 900, 1);
        $lockout = $this->setting('lockout', 300, 1);

        $failures = $counters->hit("af:{$actor}:{$userHash}", $window);

        if ($failures >= $this->setting('max_failures', 5, 1)) {
            // Created once per lockout and not extended, so the lock ends on time;
            // the next failure after it ends locks again.
            $counters->hit("alock:{$actor}:{$userHash}", $lockout);
            $crossed['brute_force'] = $failures === $this->setting('max_failures', 5, 1);
        }

        // Is this the first time this address has failed for this username, in
        // the window? A marker that a success does not clear, so a customer who
        // fails, succeeds and fails again is one username, not two.
        if ($counters->hit("ap:{$actor}:{$userHash}", $window) !== 1) {
            return $crossed;
        }

        $usernames = $counters->hit("au:{$actor}", $window);

        if ($usernames >= $this->setting('max_usernames', 10, 1)) {
            $counters->hit("alock-ip:{$actor}", $lockout);
            $crossed['credential_stuffing'] = $usernames === $this->setting('max_usernames', 10, 1);
        }

        $crossed['distributed'] = $counters->hit("aa:{$userHash}", $window) === $this->setting('max_addresses', 10, 1);

        return $crossed;
    }

    /** A successful login: that customer's failures stop counting against them. */
    public function success(string $ip, string $userHash): void
    {
        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null) {
            return;
        }

        $actor = ClientIpResolver::actorKey($ip);

        $counters->forget("af:{$actor}:{$userHash}");
        $counters->forget("alock:{$actor}:{$userHash}");
    }

    /**
     * Lift the lock on an address, a username, or both together. Failures are
     * forgotten with the lock, so the next attempt starts clean.
     *
     * @return int how many counters were cleared
     */
    public function unlock(?string $ip, ?string $username): int
    {
        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null || ($ip === null && $username === null)) {
            return 0;
        }

        $cleared = 0;
        $hash = $username === null ? null : $this->hash(strtolower(trim($username)));
        $actor = $ip === null ? null : ClientIpResolver::actorKey($ip);

        if ($actor !== null && $hash !== null) {
            $cleared += $this->forgetAll($counters, ["af:{$actor}:{$hash}", "alock:{$actor}:{$hash}"]);
        }

        if ($actor !== null && $hash === null) {
            $cleared += $this->forgetAll($counters, ["alock-ip:{$actor}", "au:{$actor}"]);
        }

        if ($hash !== null && $actor === null) {
            $cleared += $this->forgetAll($counters, ["aa:{$hash}"]);
        }

        return $cleared;
    }

    /**
     * @param  array<int, string>  $keys
     */
    private function forgetAll(CounterStore $counters, array $keys): int
    {
        $cleared = 0;

        foreach ($keys as $key) {
            if ($counters->get($key) > 0) {
                $cleared++;
            }

            $counters->forget($key);
        }

        return $cleared;
    }

    private function setting(string $key, int $default, int $minimum): int
    {
        $value = filter_var(config("threat-detection.limits.auth.{$key}", $default), FILTER_VALIDATE_INT, ['options' => ['min_range' => $minimum]]);

        return $value === false ? $default : $value;
    }
}
