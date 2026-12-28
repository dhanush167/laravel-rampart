<?php

namespace Dhanush167\ThreatDetection\Edge;

use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Makes a Cloudflare IP List match the bans that deserve to be at the edge.
 *
 * It reconciles, it does not push events. Events can be missed (a worker down, a
 * request that died), and a push that fails once leaves the list wrong until
 * someone notices. Comparing what is wanted with what is there, every few
 * minutes, repairs itself, is safe to run twice, and is what `--dry-run` shows.
 *
 * What it will not do:
 *
 *  - touch an entry it did not add. Only entries whose comment starts with
 *    {@see self::OWNER} are ever removed, so a list a person also maintains is safe;
 *  - send an address that is private, reserved, or a Cloudflare edge address
 *    (which would block the proxy, and so every visitor behind it);
 *  - remove more than half of what it owns in one go without `--force`. An empty
 *    ban table because of a bad restore or a database fault would otherwise
 *    unblock every attacker at once, which looks identical to a clean sync;
 *  - hold more than `max_items` entries.
 *
 * Cloudflare runs one bulk operation per account at a time, so a run makes at
 * most one write: removals first (an address that should be free matters more
 * than one not yet blocked), then additions, up to {@see self::BATCH} each; the
 * next run carries on.
 */
class EdgeSync
{
    public const OWNER = 'threat-detection';

    public const BATCH = 500;

    public const STATUS_KEY = 'threat-detection:edge-last';

    public function __construct(private readonly ClientIpResolver $addresses) {}

    public function enabled(): bool
    {
        return filter_var(config('threat-detection.edge.cloudflare.sync', false), FILTER_VALIDATE_BOOLEAN);
    }

    public function configured(): bool
    {
        return (string) config('threat-detection.edge.cloudflare.token', '') !== ''
            && (string) config('threat-detection.edge.cloudflare.account_id', '') !== ''
            && (string) config('threat-detection.edge.cloudflare.list_id', '') !== '';
    }

    public function client(): CloudflareList
    {
        return new CloudflareList(
            (string) config('threat-detection.edge.cloudflare.token', ''),
            (string) config('threat-detection.edge.cloudflare.account_id', ''),
            (string) config('threat-detection.edge.cloudflare.list_id', ''),
        );
    }

    /**
     * What the list should hold: address => comment.
     *
     * @return array<string, string>
     */
    public function desired(): array
    {
        $min = max(1, (int) config('threat-detection.edge.cloudflare.min_ban_minutes', 60));
        $max = max(1, (int) config('threat-detection.edge.cloudflare.max_items', 5000));

        if (!Schema::hasTable('threat_bans')) {
            return [];
        }

        // Filtered and ordered in the database, not taken from the newest N bans:
        // a flood of short bans must not push a permanent one out of view, since
        // being out of view reads as "no longer wanted" and removes it from the edge.
        // Permanent first, so that if the list is full those are the ones kept.
        $rows = DB::table('threat_bans')
            ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>=', now()->addMinutes($min)))
            ->orderByRaw('case when expires_at is null then 0 else 1 end')
            ->orderByDesc('id')
            ->limit($max * 3)
            ->get();

        $wanted = [];

        foreach ($rows as $row) {
            $address = (string) $row->address;

            if (!$this->suitable($address)) {
                continue;
            }

            $wanted[$address] ??= self::OWNER . ': ' . ($row->source === 'manual' ? 'manual' : 'automatic') . ' ban ' . gmdate('Y-m-d', $row->created_at ? Carbon::parse($row->created_at)->getTimestamp() : time());

            if (count($wanted) >= $max) {
                break;
            }
        }

        return $wanted;
    }

    /**
     * @param  array<int, array{id: string, ip: string, comment: string}>  $current
     * @param  array<string, string>|null  $desired  address => comment; what desired() says when null
     * @return array{add: array<string, string>, remove: array<string, string>, kept: int, foreign: int, owned: int}
     */
    public function plan(array $current, ?array $desired = null): array
    {
        $desired ??= $this->desired();
        $present = [];
        $remove = [];
        $foreign = 0;
        $owned = 0;

        foreach ($current as $item) {
            $key = BanStore::normalise($item['ip'], true) ?? $item['ip'];

            if (!str_starts_with($item['comment'], self::OWNER)) {
                $foreign++;
                $present[$key] = true;

                continue;
            }

            $owned++;

            if (isset($desired[$key]) && !isset($present[$key])) {
                $present[$key] = true;
            } else {
                // No longer wanted, or listed twice.
                $remove[$item['id']] = $item['ip'];
            }
        }

        $add = array_diff_key($desired, $present);

        return ['add' => $add, 'remove' => $remove, 'kept' => $owned - count($remove), 'foreign' => $foreign, 'owned' => $owned];
    }

    /**
     * Whether removing this much at once is more likely a fault than a decision.
     *
     * @param  array{remove: array<string, string>, owned: int}  $plan
     */
    public function tooManyRemovals(array $plan): bool
    {
        return $plan['owned'] >= 10 && count($plan['remove']) * 2 > $plan['owned'];
    }

    /**
     * @return array{added: int, removed: int, pending: int, note: string}
     *
     * @throws EdgeException
     */
    public function run(bool $dryRun = false, bool $force = false, bool $removeAll = false): array
    {
        $client = $this->client();

        // Taking everything this package added off the list, for when syncing is
        // switched off: otherwise its entries would stay on the list for good.
        // Asked for by name, so the mass-removal guard does not apply.
        $plan = $this->plan($client->items(), $removeAll ? [] : null);

        if (!$force && !$removeAll && $this->tooManyRemovals($plan)) {
            throw new EdgeException('Refusing to remove ' . count($plan['remove']) . " of {$plan['owned']} entries at once: that looks like a fault (an empty ban table?) rather than a decision. Check the bans, then run threat-detection:edge-sync --force if it is right.");
        }

        $remove = array_slice($plan['remove'], 0, self::BATCH, true);
        $add = array_slice($plan['add'], 0, self::BATCH, true);

        if ($dryRun) {
            return ['added' => count($add), 'removed' => count($remove), 'pending' => count($plan['add']) + count($plan['remove']) - count($add) - count($remove), 'note' => 'dry run: nothing was changed'];
        }

        try {
            if ($remove !== []) {
                $client->remove(array_keys($remove));
                $result = ['added' => 0, 'removed' => count($remove), 'pending' => count($plan['add']) + count($plan['remove']) - count($remove), 'note' => ''];
            } elseif ($add !== []) {
                $client->add(array_map(static fn (string $ip, string $comment): array => ['ip' => $ip, 'comment' => $comment], array_keys($add), array_values($add)));
                $result = ['added' => count($add), 'removed' => 0, 'pending' => count($plan['add']) - count($add), 'note' => ''];
            } else {
                $result = ['added' => 0, 'removed' => 0, 'pending' => 0, 'note' => 'already in sync'];
            }
        } catch (EdgeException $e) {
            if ($e->busy) {
                // Not a failure: Cloudflare is still applying the last change.
                $result = ['added' => 0, 'removed' => 0, 'pending' => count($plan['add']) + count($plan['remove']), 'note' => 'Cloudflare is still applying an earlier change; the next run will continue'];
            } else {
                throw $e;
            }
        }

        $this->remember(true, $result['note'] !== '' ? $result['note'] : "added {$result['added']}, removed {$result['removed']}");

        return $result;
    }

    /** What the last real run did, for the doctor and the dashboard. */
    public function remember(bool $ok, string $message): void
    {
        try {
            Cache::put(self::STATUS_KEY, ['at' => time(), 'ok' => $ok, 'message' => mb_substr($message, 0, 300)], 86400 * 7);
        } catch (\Throwable) {
            // Only a status note.
        }
    }

    /** @return array{at: int, ok: bool, message: string}|null */
    public function last(): ?array
    {
        try {
            $last = Cache::get(self::STATUS_KEY);
        } catch (\Throwable) {
            return null;
        }

        if (!is_array($last) || !isset($last['at'], $last['ok'])) {
            return null;
        }

        return ['at' => (int) $last['at'], 'ok' => (bool) $last['ok'], 'message' => (string) ($last['message'] ?? '')];
    }

    /** Whether an address belongs on someone else's edge: public, and not the edge itself. */
    private function suitable(string $address): bool
    {
        $base = explode('/', $address)[0];

        if (filter_var($base, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        if ($this->addresses->isCloudflare($base)) {
            return false;
        }

        // A range that contains an edge address would block the proxy too.
        if (str_contains($address, '/')) {
            foreach ($this->addresses->cloudflareRanges() as $edge) {
                if (IpUtils::checkIp(explode('/', $edge)[0], $address)) {
                    return false;
                }
            }
        }

        return true;
    }
}
