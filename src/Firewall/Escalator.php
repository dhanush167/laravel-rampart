<?php

namespace Dhanush167\ThreatDetection\Firewall;

use Dhanush167\ThreatDetection\Counters\CounterStore;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Rules\Decision;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * From "this request was refused" to "this address is banned".
 *
 * Every refusal is a strike against the address. Enough strikes in a window and
 * it is banned for a while, and each earlier ban in the last 30 days doubles the
 * time, up to a cap. A client that stops is let back in; one that keeps coming
 * back is gone for longer each time.
 *
 * A ban takes a client off the air, so an automatic one has to be certain it has
 * the right client. What it will never do:
 *
 *  - ban an address that is not a public one. Behind a load balancer that is
 *    not configured as a trusted proxy, *every* request comes from a private
 *    address; banning it bans the whole site;
 *  - ban a Cloudflare edge address, for the same reason one level up;
 *  - ban a whitelisted address;
 *  - ban an address twice. Each PHP worker keeps its own copy of the ban list for
 *    a few seconds, so a burst of attacks across workers keeps striking an
 *    address that is already banned. A duplicate would count as an earlier ban
 *    (doubling the next one), fire another alert, and use up the breaker below,
 *    which would let one attacker switch automatic bans off for everyone;
 *  - ban without limit. More than `max_per_window` bans in ten minutes is not a
 *    hundred separate attackers: it is a misconfiguration, or an attack on the
 *    firewall itself, and it stops and says so in the log.
 *
 * Nor does it ban an address for what another site made its browser send. Three
 * attack URLs in `<img>` tags on any page used to ban whoever looked at it. Those
 * requests are counted apart, and enough of them stop that kind of request only
 * (`holdCrossSite()`): the visitor goes on using the site, and a client that forges
 * the header to stay out of the ban list gets nowhere with it either.
 *
 * Counting needs a counter backend (see `counters`). Without one nothing is
 * counted and nothing is banned automatically; refusing by score still works.
 */
final class Escalator
{
    use LogsQuietly;

    private const BREAKER_WINDOW = 600;

    /** How long one worker holds the right to ban an address: longer than two workers can race for it. */
    private const CLAIM_SECONDS = 10;

    private static bool $breakerWarned = false;

    private static bool $sharedWarned = false;

    public function __construct(
        private readonly BanStore $bans,
        private readonly ClientIpResolver $addresses,
    ) {}

    /**
     * Record that this address was refused, and ban it if that was the last
     * straw. Returns the ban when one was made.
     */
    public function strike(string $ip, Decision $decision): ?Ban
    {
        return $this->strikeFor($ip, $decision->ruleIds, $decision->requestId);
    }

    /**
     * The same, for something that is not a scored request: a failed-login lock,
     * a scanner. One strike per call.
     *
     * @param  array<int, int>  $ruleIds
     */
    public function strikeFor(string $ip, array $ruleIds, string $requestId): ?Ban
    {
        $counters = $this->counters();

        if ($counters === null) {
            return null;
        }

        $address = ClientIpResolver::actorKey($ip);
        $window = $this->setting('window', 600, 1);

        $strikes = $counters->hit('strikes:' . $address, $window);

        if ($strikes < $this->setting('strikes', 3, 1)) {
            return null;
        }

        return $this->issue($ip, $address, $ruleIds, $requestId, "Blocked {$strikes} times within {$window} seconds");
    }

    /**
     * Ban an address for what it is plainly doing (walking the site, stuffing
     * credentials), without waiting for the strikes a request that merely
     * scored badly has to earn. Every safeguard still applies.
     *
     * @param  array<int, int>  $ruleIds
     */
    public function banNow(string $ip, array $ruleIds, string $requestId, string $reason): ?Ban
    {
        if ($this->counters() === null) {
            return null;
        }

        return $this->issue($ip, ClientIpResolver::actorKey($ip), $ruleIds, $requestId, $reason);
    }

    /**
     * A strike for a request another site's page may have sent through this
     * visitor's browser (see CrossSite). Returns the seconds such requests are
     * refused for, when this was the last straw.
     */
    public function strikeCrossSite(string $ip): ?int
    {
        $strikes = $this->counters()?->hit('xs-strikes:' . ClientIpResolver::actorKey($ip), $this->setting('window', 600, 1));

        return $strikes === null || $strikes < $this->setting('strikes', 3, 1) ? null : $this->holdCrossSite($ip);
    }

    /**
     * Refuse this address's cross-site requests, and nothing else it does, for as
     * long as a first ban lasts. Kept in the counters and not in the ban list: it
     * is not a ban, and must not double the next one or raise an alert about a
     * visitor who did nothing.
     */
    public function holdCrossSite(string $ip): ?int
    {
        $counters = $this->counters();

        if ($counters === null || $this->mayBan($ip) !== null) {
            return null;
        }

        $seconds = $this->setting('duration', 900, 1);
        $counters->hit('xs-hold:' . ClientIpResolver::actorKey($ip), $seconds);

        return $seconds;
    }

    public function holdsCrossSite(string $ip): bool
    {
        return ($this->counters()?->get('xs-hold:' . ClientIpResolver::actorKey($ip)) ?? 0) > 0;
    }

    /** The counter backend, or null when automatic bans are off or cannot be counted. */
    private function counters(): ?CounterStore
    {
        if (!filter_var(config('threat-detection.firewall.bans.enabled', true), FILTER_VALIDATE_BOOLEAN)) {
            return null;
        }

        return CounterStoreFactory::resolveForEvents();
    }

    /**
     * @param  array<int, int>  $ruleIds
     */
    private function issue(string $ip, string $address, array $ruleIds, string $requestId, string $reason): ?Ban
    {
        $counters = $this->counters();

        if ($counters === null || $this->mayBan($ip) !== null) {
            return null;
        }

        // Already banned, read from the database and not from this worker's copy of
        // the list, which can be a few seconds behind. Then a claim, for two workers
        // that reach this in the same instant. Both before the breaker, so repeats
        // do not count towards it.
        if ($this->bans->hasActive($address) || $counters->hit("ban-claim:{$address}", self::CLAIM_SECONDS) > 1) {
            return null;
        }

        // Counted only for bans that would actually be made, so the breaker
        // measures what it is meant to limit.
        if ($counters->hit('bans-made', self::BREAKER_WINDOW) > $this->setting('max_per_window', 50, 1)) {
            if (!self::$breakerWarned) {
                self::$breakerWarned = true;
                self::logOnce('breaker', 'error', 'Threat detection: more than ' . $this->setting('max_per_window', 50, 1) . ' addresses were banned in ten minutes, so automatic bans have stopped. '
                    . 'Requests are still refused by score. That many offenders at once usually means addresses are being misread (check TrustProxies and the Cloudflare setting) or the firewall itself is being attacked.');
            }

            return null;
        }

        try {
            $ban = $this->bans->ban($address, now()->addSeconds($this->duration($address)), $reason, 'auto', $ruleIds, $requestId);
        } catch (\Throwable $e) {
            // The table is missing, the database is down. The request is still
            // refused; the address just cannot be remembered.
            self::logQuietly('warning', 'Threat detection: an address reached the ban threshold but the ban could not be recorded: ' . $e->getMessage());

            return null;
        }

        $this->announce(new IpBanned($ban, $ruleIds, $requestId));

        return $ban;
    }

    /**
     * Why an automatic ban must not be made against this address, or null when
     * it may be. Exposed for the doctor and for tests.
     */
    public function mayBan(string $ip): ?string
    {
        if (($shared = $this->sharedAddress($ip)) !== null) {
            return $shared;
        }

        if (app(ThreatDetectionService::class)->isWhitelisted($ip)) {
            return 'it is whitelisted';
        }

        if ($this->bans->activeCount() >= $this->setting('max_active', 10000, 1)) {
            return 'the ban list is full';
        }

        return null;
    }

    /** Seconds for the next ban of an address: the base, doubled for each ban in the last 30 days, capped. */
    /**
     * Why this address is probably not one client, or null when it can be acted on.
     *
     * A private or reserved address (unless `bans.allow_private`, for an intranet
     * application) is what every visitor looks like behind a load balancer that is
     * not a trusted proxy; a Cloudflare edge address is the same one level up.
     * Refusing such an address refuses everybody behind it, so bans, rate limits
     * and login locks all record it and leave it alone.
     */
    public function sharedAddress(string $ip): ?string
    {
        if (!filter_var(config('threat-detection.firewall.bans.allow_private', false), FILTER_VALIDATE_BOOLEAN)
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return 'it is a private or reserved address (is a proxy in front of the application not trusted?)';
        }

        if ($this->addresses->isCloudflare($ip)) {
            return 'it is a Cloudflare edge address (the visitor behind it was not identified)';
        }

        return null;
    }

    /**
     * Say once, in words an operator can act on, that something was not done to
     * an address because it is shared.
     */
    public function noteShared(string $ip, string $why, string $what): void
    {
        if (self::$sharedWarned) {
            return;
        }

        self::$sharedWarned = true;
        self::logOnce('shared:' . $ip, 'warning', "Threat detection: {$what} was reached by {$ip} and not enforced, because {$why}. Requests from it are recorded as would_block. "
            . 'If every visitor arrives from that address, trust the proxy in front of the application (TrustProxies), set THREAT_DETECTION_CLOUDFLARE=true if that proxy is Cloudflare, or set firewall.bans.allow_private for an intranet application.');
    }

    private function duration(string $address): int
    {
        $base = $this->setting('duration', 900, 1);
        $cap = max($base, $this->setting('max_duration', 86400, 1));

        if (!filter_var(config('threat-detection.firewall.bans.escalate', true), FILTER_VALIDATE_BOOLEAN)) {
            return min($base, $cap);
        }

        $prior = min($this->bans->priorBans($address, 30), 20);

        return (int) min($cap, $base * (2 ** $prior));
    }

    private function setting(string $key, int $default, int $minimum): int
    {
        $value = filter_var(config("threat-detection.firewall.bans.{$key}", $default), FILTER_VALIDATE_INT, ['options' => ['min_range' => $minimum]]);

        return $value === false ? $default : $value;
    }

    private function announce(object $event): void
    {
        try {
            event($event);
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a listener for ' . class_basename($event) . ' failed: ' . $e->getMessage());
        }
    }

    public static function flushCaches(): void
    {
        self::$breakerWarned = false;
        self::$sharedWarned = false;
        self::flushLoggedOnce();
    }
}
