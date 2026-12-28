<?php

namespace Dhanush167\ThreatDetection\Firewall;

use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * The addresses the firewall refuses, and the history of earlier bans.
 *
 * Bans live in the database, because they must outlast a process and be the same
 * on every server, but the database is not asked on every request. The active
 * ones are read into a snapshot (one cache entry, refreshed every 30 seconds)
 * and a request costs one array lookup. A ban made or lifted on this server is
 * visible to it at once; another server sees it within the snapshot's lifetime.
 *
 * The store fails open. If the cache and the database are both unreachable the
 * last snapshot that worked is used, and if there never was one, nobody is
 * banned: a firewall that locks everyone out when its own storage fails is a
 * bigger problem than the attackers it was keeping out.
 */
final class BanStore
{
    use LogsQuietly;

    private const CACHE_KEY = 'threat-detection:bans';

    /** How long a snapshot is shared through the cache. */
    private const SNAPSHOT_SECONDS = 30;

    /** How long one process keeps a snapshot before asking the cache again. */
    private const MEMO_SECONDS = 5;

    /** The narrowest range a person may ban: /8 for IPv4, /32 for IPv6. Anything wider is a mistake. */
    private const WIDEST_V4 = 8;

    private const WIDEST_V6 = 32;

    /** @var array{exact: array<string, array{0: ?int, 1: ?string, 2: int}>, cidr: array<int, array{0: string, 1: ?int, 2: ?string, 3: int}>}|null */
    private static ?array $lastGood = null;

    /** @var array{exact: array<string, array{0: ?int, 1: ?string, 2: int}>, cidr: array<int, array{0: string, 1: ?int, 2: ?string, 3: int}>}|null */
    private static ?array $memo = null;

    private static int $memoAt = 0;

    private static bool $degradedWarned = false;

    /** The ban that applies to this address right now, if any. The per-request call. */
    public function find(string $ip): ?Ban
    {
        if ($ip === '') {
            return null;
        }

        $snapshot = $this->snapshot();
        $key = ClientIpResolver::actorKey($ip);
        $now = now()->getTimestamp();

        if (isset($snapshot['exact'][$key])) {
            [$expires, $reason, $id] = $snapshot['exact'][$key];

            if ($expires === null || $expires > $now) {
                return new Ban($key, $expires, $reason, $id);
            }
        }

        foreach ($snapshot['cidr'] as [$cidr, $expires, $reason, $id]) {
            if (($expires === null || $expires > $now) && IpUtils::checkIp($ip, $cidr)) {
                return new Ban($cidr, $expires, $reason, $id, 'manual');
            }
        }

        return null;
    }

    /**
     * Ban an address (or a CIDR range) until a time, or for ever with null.
     *
     * @param  array<int, int>  $ruleIds
     *
     * @throws \InvalidArgumentException for an address that is not one, or a range too wide to be anything but a mistake
     */
    public function ban(string $address, ?\DateTimeInterface $until, string $reason, string $source = 'auto', array $ruleIds = [], ?string $requestId = null, ?string $by = null): Ban
    {
        $canonical = self::normalise($address);

        if ($canonical === null) {
            throw new \InvalidArgumentException("'{$address}' is not an IP address, or is a range too wide to ban (narrowest /8 for IPv4, /32 for IPv6).");
        }

        $expires = $until === null ? null : Carbon::instance($until);

        $id = DB::table('threat_bans')->insertGetId([
            'address' => $canonical,
            'source' => $source,
            'reason' => $reason === '' ? null : mb_substr($reason, 0, 255),
            'rule_ids' => $ruleIds === [] ? null : mb_substr(implode(',', $ruleIds), 0, 255),
            'request_id' => $requestId,
            'created_by' => $by === null ? null : mb_substr($by, 0, 64),
            'expires_at' => $expires,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $this->flush();

        return new Ban($canonical, $expires?->getTimestamp(), $reason, (int) $id, $source);
    }

    /**
     * Lift every active ban on an address. Rows are kept, ended now: the next
     * ban of the address is longer for the history.
     *
     * @return int how many bans were lifted
     */
    public function unban(string $address): int
    {
        $canonical = self::normalise($address, true);

        if ($canonical === null) {
            return 0;
        }

        $lifted = DB::table('threat_bans')
            ->where('address', $canonical)
            ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))
            ->update(['expires_at' => now(), 'updated_at' => now()]);

        $this->flush();

        return $lifted;
    }

    /**
     * Bans of this address in the last N days, expired or not: what the next
     * one is made longer for.
     */
    public function priorBans(string $address, int $days = 30): int
    {
        try {
            return DB::table('threat_bans')
                ->where('address', $address)
                ->where('created_at', '>=', now()->subDays($days))
                ->count();
        } catch (\Throwable) {
            return 0;
        }
    }

    /**
     * Whether this exact address (as normalised) has a ban in force, read from the
     * database rather than the snapshot. For the escalator, which must not ban twice
     * while another worker's snapshot is still catching up.
     */
    public function hasActive(string $address): bool
    {
        $canonical = self::normalise($address, true);

        if ($canonical === null) {
            return false;
        }

        try {
            return DB::table('threat_bans')
                ->where('address', $canonical)
                ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))
                ->exists();
        } catch (\Throwable) {
            // No table, no database: the ban that follows cannot be written either.
            return false;
        }
    }

    /** How many bans are in force: what the snapshot holds. */
    public function activeCount(): int
    {
        $snapshot = $this->snapshot();

        return count($snapshot['exact']) + count($snapshot['cidr']);
    }

    /**
     * Bans in force, or every ban on record, newest first. Read from the
     * database, not the snapshot: this is for a person looking, not a request.
     *
     * @return array<int, \stdClass>
     */
    public function listing(bool $everything = false, int $limit = 200): array
    {
        if (!Schema::hasTable('threat_bans')) {
            return [];
        }

        $query = DB::table('threat_bans')->orderByDesc('id')->limit($limit);

        if (!$everything) {
            $query->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()));
        }

        return $query->get()->all();
    }

    /** Forget the snapshot, here and in the cache, so the next request reads the database. */
    public function flush(): void
    {
        self::$memo = null;
        self::$lastGood = null;

        try {
            Cache::forget(self::CACHE_KEY);
        } catch (\Throwable) {
            // Expires on its own within the snapshot's lifetime.
        }
    }

    /**
     * An address as the key it is stored and matched under: an IPv4 address, an
     * IPv6 /64 (what a subscriber owns), or a CIDR range. Null for something
     * that is none of those.
     *
     * @param  bool  $lenient  accept a range of any width (for lifting a ban, which should never fail on width)
     */
    public static function normalise(string $input, bool $lenient = false): ?string
    {
        $input = trim($input);

        if (!str_contains($input, '/')) {
            return filter_var($input, FILTER_VALIDATE_IP) === false ? null : ClientIpResolver::actorKey($input);
        }

        [$ip, $mask] = explode('/', $input, 2);

        if (filter_var($ip, FILTER_VALIDATE_IP) === false || !ctype_digit($mask)) {
            return null;
        }

        $bits = (int) $mask;
        $v6 = str_contains($ip, ':');

        if ($bits > ($v6 ? 128 : 32) || (!$lenient && $bits < ($v6 ? self::WIDEST_V6 : self::WIDEST_V4))) {
            return null;
        }

        $packed = inet_pton($ip);

        if ($packed === false) {
            return null;
        }

        // The network address, so 198.51.100.7/24 and 198.51.100.0/24 are one ban.
        $network = '';

        for ($i = 0, $left = $bits; $i < strlen($packed); $i++, $left -= 8) {
            $byte = ord($packed[$i]);
            $network .= chr($left >= 8 ? $byte : ($left <= 0 ? 0 : $byte & (0xFF << (8 - $left))));
        }

        $text = inet_ntop($network);

        if ($text === false) {
            return null;
        }

        // A single IPv4 address written as a /32 is just the address, which is
        // what the fast exact-match lookup is keyed on.
        return (!$v6 && $bits === 32) ? $text : $text . '/' . $bits;
    }

    /**
     * @return array{exact: array<string, array{0: ?int, 1: ?string, 2: int}>, cidr: array<int, array{0: string, 1: ?int, 2: ?string, 3: int}>}
     */
    private function snapshot(): array
    {
        if (self::$memo !== null && now()->getTimestamp() - self::$memoAt < self::MEMO_SECONDS) {
            return self::$memo;
        }

        try {
            $snapshot = Cache::get(self::CACHE_KEY);

            if (!self::isSnapshot($snapshot)) {
                $snapshot = $this->load();

                // A store that cannot be written (a directory the web server does
                // not own, a full disk) answers false, and then every request read
                // the ban table again without a word. Say so.
                if (!Cache::put(self::CACHE_KEY, $snapshot, self::SNAPSHOT_SECONDS)) {
                    self::cacheUnusable();
                }
            }
        } catch (\Throwable $e) {
            self::cacheUnusable($e->getMessage());

            try {
                $snapshot = $this->load();
            } catch (\Throwable $e) {
                $this->degraded($e);

                return self::$memo = self::$lastGood ?? ['exact' => [], 'cidr' => []];
            }
        }

        self::$memoAt = now()->getTimestamp();

        return self::$memo = self::$lastGood = $snapshot;
    }

    /** Said once an hour: without the cache, every request reads the ban table. */
    private static function cacheUnusable(string $why = ''): void
    {
        self::logOnce('snapshot-unwritable', 'warning', 'Threat detection: the ban list could not be saved to the cache, so it is read from the database on every request. '
            . 'Check that the cache store is writable by the web server.' . ($why === '' ? '' : ' ' . $why));
    }

    /**
     * Whether a value read back from the cache is a snapshot this class wrote.
     *
     * @phpstan-assert-if-true array{exact: array<string, array{0: ?int, 1: ?string, 2: int}>, cidr: array<int, array{0: string, 1: ?int, 2: ?string, 3: int}>} $value
     */
    private static function isSnapshot(mixed $value): bool
    {
        return is_array($value) && isset($value['exact'], $value['cidr']) && is_array($value['exact']) && is_array($value['cidr']);
    }

    /**
     * @return array{exact: array<string, array{0: ?int, 1: ?string, 2: int}>, cidr: array<int, array{0: string, 1: ?int, 2: ?string, 3: int}>}
     */
    private function load(): array
    {
        $snapshot = ['exact' => [], 'cidr' => []];

        if (!Schema::hasTable('threat_bans')) {
            return $snapshot;
        }

        $rows = DB::table('threat_bans')
            ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))
            ->orderByDesc('id')
            ->limit(max(100, (int) config('threat-detection.firewall.bans.max_active', 10000)) + 1000)
            ->get(['id', 'address', 'reason', 'expires_at']);

        foreach ($rows as $row) {
            $expires = $row->expires_at === null ? null : Carbon::parse($row->expires_at)->getTimestamp();
            $address = (string) $row->address;

            // A /64 written as a range is the key an IPv6 client is counted under.
            if (!str_contains($address, '/') || (str_contains($address, ':') && str_ends_with($address, '/64'))) {
                $snapshot['exact'][$address] = [$expires, $row->reason, (int) $row->id];
            } else {
                $snapshot['cidr'][] = [$address, $expires, $row->reason, (int) $row->id];
            }
        }

        return $snapshot;
    }

    private function degraded(\Throwable $e): void
    {
        if (self::$degradedWarned) {
            return;
        }

        self::$degradedWarned = true;
        self::logOnce('ban-list-unreadable', 'error', 'Threat detection: the ban list cannot be read, so '
            . (self::$lastGood === null ? 'nobody is banned' : 'the last list that could be read is in use')
            . ' until it can: ' . $e->getMessage());
    }

    /** Drop what this process remembered, so changed storage takes effect (tests, Octane reloads). */
    public static function flushCaches(): void
    {
        self::$memo = null;
        self::$lastGood = null;
        self::$memoAt = 0;
        self::$degradedWarned = false;
        self::flushLoggedOnce();
    }
}
