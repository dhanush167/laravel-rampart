<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Dhanush167\ThreatDetection\Support\Pseudonym;
use Illuminate\Http\Request;

/**
 * Applies the configured rate-limit policies to a request.
 *
 * Laravel already has `throttle`, and this does not replace it. What it adds is
 * what a firewall needs from one: an IPv6 client is one client (counted by its
 * /64, not by each of the 2^64 addresses it can rotate through); the real
 * address behind Cloudflare is the one counted; a limit can count by a field of
 * the request (a login's username) as well as by address; and a breach is
 * recorded, can feed a ban, and can be watched in monitor mode before it
 * refuses anyone.
 */
final class RateLimiter
{
    use LogsQuietly;

    private static bool $problemsWarned = false;

    public function __construct(private readonly SlidingWindow $window = new SlidingWindow) {}

    /** @return array<string, LimitPolicy> */
    public function policies(): array
    {
        $problems = [];
        $policies = LimitPolicy::fromConfig(config('threat-detection.limits.policies', []), $problems);

        if ($problems !== [] && !self::$problemsWarned) {
            self::$problemsWarned = true;
            self::logOnce('policy-problems', 'warning', 'Threat detection: limits.policies has entries that were skipped: ' . implode('; ', $problems) . '.');
        }

        return $policies;
    }

    /**
     * Count the request against every policy that applies to it, and return the
     * worst breach, if any.
     *
     * Every applicable policy is counted even after one is breached, so that its
     * numbers stay true whatever order the policies are in.
     *
     * @param  bool  $userKnown  true from the route middleware, which runs after authentication
     * @param  array<int, string>|null  $only  limit this to the named policies
     * @param  array<int, string>  $counted  filled with the names of the policies that were counted
     */
    public function check(Request $request, string $ip, bool $userKnown = false, ?array $only = null, array &$counted = [], bool $sharedAddress = false): ?Breach
    {
        $uri = ltrim($request->path(), '/');
        $worst = null;

        foreach ($this->policies() as $policy) {
            if ($only !== null && !in_array($policy->name, $only, true)) {
                continue;
            }

            // The pass the global middleware makes cannot know the user, so it
            // leaves per-user policies to the route middleware that can. And a
            // per-user policy is never counted per address instead: that would
            // be a different limit, silently.
            if ($policy->needsUser() && ($only === null || !$userKnown)) {
                continue;
            }

            if (!$policy->appliesTo($request, $uri)) {
                continue;
            }

            $allowance = $this->window->attempt($this->key($policy, $request, $ip), $policy->limit, $policy->per);

            if ($allowance === null) {
                continue;
            }

            $counted[] = $policy->name;

            if (!$allowance->exceeded()) {
                continue;
            }

            $breach = new Breach('policy', $policy->name, max(1, $allowance->retryAfter), $policy->limit, in_array('ip', $policy->by, true));

            // The worst one that can be acted on, before the longest: behind a shared
            // address a per-address limit is only recorded, and must not hide a
            // per-user one that is still enforced.
            $rank = static fn (Breach $b): array => [!($sharedAddress && $b->byAddress), $b->retryAfter];

            if ($worst === null || $rank($breach) > $rank($worst)) {
                $worst = $breach;
            }
        }

        return $worst;
    }

    /**
     * What the policy is counting this request against: the client's address
     * network, the signed-in user, and any request fields it names. Fields are
     * hashed, so a username never sits in the cache in the clear.
     */
    private function key(LimitPolicy $policy, Request $request, string $ip): string
    {
        $parts = [];

        foreach ($policy->by as $by) {
            $parts[] = match (true) {
                $by === 'ip' => ClientIpResolver::actorKey($ip),
                $by === 'user' => $this->userPart($request, $ip),
                default => 'f' . self::fieldHash($request, substr($by, 6)),
            };
        }

        return $policy->name . '|' . implode('|', $parts);
    }

    /**
     * The signed-in user, or, for a guest, the guest's address.
     *
     * A guest has no identity of their own, and counting them all as "nobody"
     * would put every guest in one bucket, so one noisy guest would exhaust the
     * limit for all the others.
     */
    private function userPart(Request $request, string $ip): string
    {
        $id = $request->user()?->getAuthIdentifier();

        return is_scalar($id) ? 'u' . $id : 'g' . ClientIpResolver::actorKey($ip);
    }

    /** A short stable hash of a request field, ignoring case and surrounding space. */
    public static function fieldHash(Request $request, string $field): string
    {
        $value = $request->input($field);

        if (!is_scalar($value) || trim((string) $value) === '') {
            return '-';
        }

        return Pseudonym::of(strtolower(trim((string) $value)));
    }

    public static function flushCaches(): void
    {
        self::$problemsWarned = false;
        self::flushLoggedOnce();
    }
}
