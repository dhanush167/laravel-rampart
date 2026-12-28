<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

/**
 * Telling Googlebot from somebody who says they are.
 *
 * A search engine's crawler follows every stale link it has ever seen and does so
 * fast, so it trips exactly the 404 and rate counters that catch a scanner.
 * Banning it removes the site from search results. But the User-Agent is
 * whatever the client says, so trusting it hands every scanner a way out.
 *
 * The check is the one the search engines document: the address must resolve
 * *back* to a host name under the engine's domain (reverse DNS), and that host
 * name must resolve *forward* to the same address. An attacker controls their
 * own reverse DNS, but not googlebot.com's forward records.
 *
 * It is never done in the request path. A resolver can stall for seconds and PHP
 * has no per-call timeout. Instead:
 *
 *  - a verdict that is already cached is used (verified: exempt; failed: not);
 *  - with none, the client is given the benefit of the doubt *for this request*
 *    and the check is run after the response has been sent;
 *  - the next request finds the verdict.
 *
 * So a forged Googlebot gets one free request per address per hour, and the
 * exemption it buys is only from the rate and scanner counters. It never excuses
 * an attack in the request itself.
 *
 * The lookup is bounded. Even after the response a lookup holds a PHP worker for as
 * long as the resolver takes, and an attacker runs the reverse-DNS server for their
 * own addresses, so they can make it as slow as they like. Sending a forged
 * Googlebot from many addresses would park a worker per address. So only
 * `max_lookups_per_minute` are started, and when that is spent a claimed crawler is
 * treated as any other client: the safe direction. A real crawler is verified as
 * soon as there is room.
 */
final class BotVerifier
{
    use LogsQuietly;

    /** How long a failed check is remembered. Short, so a crawler whose DNS was briefly wrong recovers. */
    private const FAILED_SECONDS = 3600;

    public function __construct(private readonly DnsLookup $dns) {}

    /** Which known crawler the User-Agent claims to be, or null for none. */
    public function claims(Request $request): ?string
    {
        $agent = strtolower((string) $request->userAgent());

        if ($agent === '') {
            return null;
        }

        foreach (array_keys($this->allowed()) as $token) {
            if (str_contains($agent, $token)) {
                return $token;
            }
        }

        return null;
    }

    /**
     * Whether to leave this client out of the rate and scanner counters.
     */
    public function exempt(Request $request, string $ip): bool
    {
        if (!filter_var(config('threat-detection.limits.bots.verify', true), FILTER_VALIDATE_BOOLEAN)) {
            return false;
        }

        $token = $this->claims($request);

        if ($token === null) {
            return false;
        }

        try {
            $verdict = Cache::get($this->key($ip, $token));
        } catch (\Throwable) {
            // Cannot say, so do not exempt: the safe direction is to count them.
            return false;
        }

        if ($verdict === 'yes') {
            return true;
        }

        if ($verdict === 'no') {
            return false;
        }

        // No verdict yet. The benefit of the doubt is only for as long as a check
        // can actually be made; with the budget spent there is none to give.
        return $this->schedule($ip, $token);
    }

    /**
     * Run the two-step DNS check now and remember the answer.
     */
    public function verify(string $ip, string $token): bool
    {
        $suffixes = $this->allowed()[$token] ?? [];
        $ok = false;

        try {
            // Host names are case-insensitive, and a resolver is free to answer in any case.
            $host = $this->dns->reverse($ip);
            $host = $host === null ? null : strtolower(rtrim($host, '.'));

            if ($host !== null && $this->endsWithAny($host, $suffixes)) {
                $canonical = inet_pton($ip);

                foreach ($this->dns->forward($host) as $address) {
                    if ($canonical !== false && inet_pton($address) === $canonical) {
                        $ok = true;

                        break;
                    }
                }
            }
        } catch (\Throwable $e) {
            self::logQuietly('warning', "Threat detection: crawler verification for {$ip} failed: " . $e->getMessage());
        }

        try {
            $ttl = $ok ? max(1, (int) config('threat-detection.limits.bots.trust_hours', 24)) * 3600 : self::FAILED_SECONDS;
            Cache::put($this->key($ip, $token), $ok ? 'yes' : 'no', $ttl);
        } catch (\Throwable) {
            // Verified again next time.
        }

        return $ok;
    }

    /**
     * Arrange to check this address after the response, once, within the budget.
     *
     * @return bool whether a check is going to be made, which is what the benefit of the doubt rests on
     */
    private function schedule(string $ip, string $token): bool
    {
        $key = $this->key($ip, $token);

        try {
            // Concurrent first requests from one crawler would each run the lookup, and
            // one request asks several times. Only the cache may remember that a check
            // is under way, because there it expires: a note kept in the process
            // exempted a forged crawler for as long as the process lived (Octane), once
            // the failed verdict was forgotten. A cache that keeps nothing cannot say
            // that one is, so there is no benefit of the doubt.
            if (!Cache::add($key . ':pending', 1, 120)) {
                return Cache::has($key . ':pending');
            }

            if (!$this->withinBudget()) {
                Cache::forget($key . ':pending');

                return false;
            }
        } catch (\Throwable) {
            return false;
        }

        app()->terminating(function () use ($ip, $token): void {
            $this->verify($ip, $token);
        });

        return true;
    }

    /** Lookups started in the last minute, across the whole application, against `max_lookups_per_minute`. */
    private function withinBudget(): bool
    {
        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null) {
            // Nothing to count lookups with, so nothing to bound them: do not start any.
            return false;
        }

        $max = filter_var(config('threat-detection.limits.bots.max_lookups_per_minute', 30), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return $counters->hit('botverify', 60) <= ($max === false ? 30 : $max);
    }

    /**
     * @param  array<int, string>  $suffixes
     */
    private function endsWithAny(string $host, array $suffixes): bool
    {
        foreach ($suffixes as $suffix) {
            if ($suffix !== '' && str_ends_with($host, strtolower($suffix))) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string, array<int, string>> user-agent token => host suffixes */
    private function allowed(): array
    {
        $allowed = [];

        foreach ((array) config('threat-detection.limits.bots.allow', []) as $token => $suffixes) {
            if (is_string($token) && $token !== '') {
                $allowed[strtolower($token)] = array_values(array_filter((array) $suffixes, 'is_string'));
            }
        }

        return $allowed;
    }

    private function key(string $ip, string $token): string
    {
        return 'threat-detection:bot:' . $token . ':' . sha1($ip);
    }
}
