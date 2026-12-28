<?php

namespace Dhanush167\ThreatDetection\Support;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Who is really on the other end of this request.
 *
 * `$request->ip()` is only as good as the application's TrustProxies. Behind
 * Cloudflare that goes wrong in two directions: with no trusted proxies every
 * visitor appears to be a Cloudflare edge address (so banning one "attacker"
 * bans everyone behind that edge), and with every proxy trusted any client
 * that reaches the origin directly can claim to be any address it likes.
 *
 * CF-Connecting-IP is believed only when the operator says the site is behind
 * Cloudflare (`proxy.cloudflare.enabled`, off by default) *and* the connection
 * comes from a Cloudflare range. A header sent by anything else is ignored.
 *
 * The range alone is not proof. Anyone can run a Cloudflare Worker, a Worker
 * can send a request straight to an origin that is not proxied, and Cloudflare
 * documents that it may set CF-Connecting-IP to whatever it likes when it does.
 * Such a request arrives from a genuine Cloudflare address. That is why this is
 * off unless asked for, and why `proxy.cloudflare.secret` exists: a header that
 * a Transform Rule in the operator's own zone adds to every request, which a
 * request that did not pass through that zone cannot carry. With a secret set,
 * a Cloudflare connection without it is known only by the edge address it came
 * from, which nothing it sends can change.
 */
class ClientIpResolver
{
    use LogsQuietly;

    /** The header the shared secret arrives in, unless `proxy.cloudflare.secret_header` names another. */
    private const DEFAULT_SECRET_HEADER = 'X-Origin-Verify';

    private static bool $notEnabledWarned = false;

    private static bool $unverifiedWarned = false;

    /** @var array<int, string>|null */
    private static ?array $bundledRanges = null;

    private static ?string $bundledUpdated = null;

    /**
     * The client's address, even when Symfony will not name it.
     *
     * When an application trusts both `Forwarded` and `X-Forwarded-For`, a
     * client that sends the two with different addresses makes ip() throw
     * ConflictingHeadersException. Symfony throws only the first time; after
     * that it answers 0.0.0.0, which is never a client, so that is treated as
     * the same refusal and the address the connection came from is used: the
     * one fact about the client no header can change.
     */
    public function resolve(Request $request): string
    {
        $peer = (string) $request->server->get('REMOTE_ADDR', '');
        $header = trim((string) $request->headers->get('CF-Connecting-IP', ''));

        if ($this->cloudflareEnabled()) {
            if ($this->isCloudflare($peer)) {
                if (!$this->cameThroughOwnZone($request)) {
                    $this->warnUnverified();

                    // Not $request->ip(): X-Forwarded-For was the sender's to write too.
                    return $peer;
                }

                if (filter_var($header, FILTER_VALIDATE_IP) !== false) {
                    return $header;
                }
            }
        } elseif ($header !== '' && $this->isCloudflare($peer)) {
            $this->warnNotEnabled();
        }

        try {
            $ip = (string) $request->ip();
        } catch (\Throwable) {
            $ip = '';
        }

        if ($ip === '' || $ip === '0.0.0.0') {
            return $peer !== '' ? $peer : $ip;
        }

        return $ip;
    }

    /** Whether the address is inside a Cloudflare edge range. */
    public function isCloudflare(string $ip): bool
    {
        $ranges = $this->cloudflareRanges();

        return $ip !== '' && $ranges !== [] && IpUtils::checkIp($ip, $ranges);
    }

    /**
     * The key a client is counted under: the address itself for IPv4, and the
     * /64 for IPv6.
     *
     * One IPv6 subscriber owns a whole /64 (2^64 addresses) and can change
     * address on every request, so a counter keyed on the full address never
     * reaches its threshold.
     */
    public static function actorKey(string $ip): string
    {
        $packed = @inet_pton($ip);

        if ($packed === false) {
            return $ip;
        }

        if (strlen($packed) === 4) {
            return $ip;
        }

        // ::ffff:a.b.c.d is an IPv4 client reaching a dual-stack socket.
        if (str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($packed, 12, 4));
        }

        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    public function cloudflareEnabled(): bool
    {
        return filter_var(config('threat-detection.proxy.cloudflare.enabled', false), FILTER_VALIDATE_BOOLEAN);
    }

    /** Whether the operator has set a secret that proves a request came through their own zone. */
    public function hasZoneSecret(): bool
    {
        return $this->zoneSecret() !== '';
    }

    /**
     * The name of the header the secret arrives in, lower-case. It is a
     * credential, so it is left out of everything that is scanned or stored.
     */
    public static function secretHeader(): string
    {
        $name = config('threat-detection.proxy.cloudflare.secret_header');

        return strtolower(is_string($name) && trim($name) !== '' ? trim($name) : self::DEFAULT_SECRET_HEADER);
    }

    private function zoneSecret(): string
    {
        $secret = config('threat-detection.proxy.cloudflare.secret');

        return is_scalar($secret) ? trim((string) $secret) : '';
    }

    /** True when there is no secret to check, or the request carries it. */
    private function cameThroughOwnZone(Request $request): bool
    {
        $secret = $this->zoneSecret();

        return $secret === '' || hash_equals($secret, trim((string) $request->headers->get(self::secretHeader(), '')));
    }

    private function warnNotEnabled(): void
    {
        if (!self::$notEnabledWarned) {
            self::$notEnabledWarned = true;
            self::logOnce('cloudflare-not-enabled', 'warning', 'Threat detection: a request arrived from a Cloudflare address with a CF-Connecting-IP header, which is not used because THREAT_DETECTION_CLOUDFLARE is not on. '
                . 'If this site is behind Cloudflare, set it to true, or every visitor looks like a Cloudflare address. If it is not, someone may be trying to pass as another address and there is nothing to do.');
        }
    }

    private function warnUnverified(): void
    {
        if (!self::$unverifiedWarned) {
            self::$unverifiedWarned = true;
            self::logOnce('cloudflare-unverified', 'warning', 'Threat detection: a request arrived from a Cloudflare address without the secret in ' . self::secretHeader() . ', so what it says about the visitor was not believed. '
                . 'If every request does this, check the Transform Rule that adds the header. If only some do, they did not come through your Cloudflare zone.');
        }
    }

    /** Drop what was remembered for this process, so a warning can be given again. */
    public static function flushCaches(): void
    {
        self::$notEnabledWarned = false;
        self::$unverifiedWarned = false;
        self::flushLoggedOnce();
    }

    /**
     * The ranges in force: the application's own list when it sets one,
     * otherwise the one shipped with the package.
     *
     * @return array<int, string>
     */
    public function cloudflareRanges(): array
    {
        $configured = config('threat-detection.proxy.cloudflare.ranges');

        if (is_array($configured) && $configured !== []) {
            return array_values(array_filter(
                array_map(static fn ($range): string => is_string($range) ? trim($range) : '', $configured),
                static fn (string $range): bool => $range !== ''
            ));
        }

        return self::bundled()['ranges'];
    }

    /** The date the shipped list was last checked, or null when the application supplies its own. */
    public function bundledListDate(): ?string
    {
        $configured = config('threat-detection.proxy.cloudflare.ranges');

        if (is_array($configured) && $configured !== []) {
            return null;
        }

        return self::bundled()['updated'];
    }

    /**
     * @return array{updated: string, ranges: array<int, string>}
     */
    private static function bundled(): array
    {
        if (self::$bundledRanges === null) {
            /** @var array{updated: string, ranges: array<int, string>} $data */
            $data = require __DIR__ . '/../../resources/data/cloudflare-ips.php';

            self::$bundledRanges = $data['ranges'];
            self::$bundledUpdated = $data['updated'];
        }

        return ['updated' => (string) self::$bundledUpdated, 'ranges' => self::$bundledRanges];
    }
}
