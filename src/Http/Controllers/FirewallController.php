<?php

namespace Dhanush167\ThreatDetection\Http\Controllers;

use Dhanush167\ThreatDetection\Alerts\AlertDispatcher;
use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\HttpFoundation\Response;

/**
 * What the firewall is doing right now: the data behind the dashboard's live
 * panel, and the two controls on it.
 *
 * Reading is behind the same gate as the rest of the dashboard
 * (viewThreatDetection). Lifting a ban and pausing enforcement change what the
 * firewall does to real visitors, so they are behind the stronger one
 * (manageThreatDetection, with its CSRF check), exactly as marking a false
 * positive is.
 */
class FirewallController extends Controller
{
    /** The columns the live feed can read on every install. */
    private const EVENT_COLUMNS = ['id', 'created_at', 'ip_address', 'url', 'type', 'threat_level', 'confidence_score', 'is_false_positive', 'action_taken'];

    /** The columns added by the rule-engine migration, read when the table has them. */
    private const OPTIONAL_EVENT_COLUMNS = ['rule_ids', 'anomaly_score', 'request_id'];

    public function status(EnforcementState $state, BanStore $bans, TrafficReport $report, AlertDispatcher $alerts): Response
    {
        return $this->safe(function () use ($state, $bans, $report, $alerts) {
            $configured = $state->configured();
            $paused = $configured === 'enforce' && $state->isPaused();

            $listing = array_slice($bans->listing(false, 25), 0, 25);

            return response()->json(['success' => true, 'data' => [
                'mode' => [
                    'configured' => $configured,
                    'effective' => $paused ? 'monitor' : $configured,
                    'paused' => $paused,
                    'whitelist' => config('threat-detection.firewall.whitelist', 'skip'),
                ],
                'counters' => CounterStoreFactory::resolveForEvents()?->name(),
                'bans' => [
                    'active' => $this->activeBans($bans),
                    'items' => array_map(fn (\stdClass $row): array => $this->banRow($row), $listing),
                ],
                'stats' => [
                    'available' => $report->available(),
                    'last_rolled_at' => $report->lastRolledAt()?->toIso8601String(),
                    'last_hour' => $report->window(60),
                    'top_rules' => $report->topRules(24, 8),
                ],
                'alert_channels' => $alerts->configuredChannels(),
                'can_manage' => Gate::allows('manageThreatDetection'),
            ]]);
        });
    }

    /**
     * Detections newer than `since_id`, oldest first, for the live feed.
     *
     * With no `since_id` it returns the latest few so the feed starts populated.
     * The ETag is the newest id and the count asked for, so a poll with nothing
     * new is a 304 with no body, and an open dashboard costs one indexed
     * lookup every few seconds.
     */
    public function events(Request $request): Response
    {
        return $this->safe(function () use ($request) {
            $table = (string) config('threat-detection.table_name', 'threat_logs');
            $since = max(0, (int) $request->query('since_id', 0));
            $limit = max(1, min(100, (int) $request->query('limit', 40)));

            $newest = (int) DB::table($table)->max('id');
            $etag = 'W/"' . $newest . '-' . $limit . '-' . ($since === 0 ? 'f' : 's') . '"';

            if ($since > 0 && $request->headers->get('If-None-Match') === $etag) {
                return response('', 304)->header('ETag', $etag);
            }

            $columns = [...self::EVENT_COLUMNS, ...array_values(array_filter(self::OPTIONAL_EVENT_COLUMNS, fn (string $c): bool => Schema::hasColumn($table, $c)))];

            $query = DB::table($table)->select($columns);

            $rows = $since > 0
                ? $query->where('id', '>', $since)->orderBy('id')->limit($limit)->get()
                : $query->orderByDesc('id')->limit($limit)->get()->reverse()->values();

            // With its zone, so a browser in another one shows the right time: the
            // column is a bare timestamp in the application's zone.
            $data = $rows->map(function (object $row) use ($columns): array {
                $event = array_intersect_key((array) $row, array_flip($columns));
                $event['created_at'] = $event['created_at'] === null ? null : Carbon::parse($event['created_at'], (string) config('app.timezone', 'UTC'))->toIso8601String();

                return $event;
            })->all();

            return response()->json([
                'success' => true,
                'data' => ['events' => $data, 'last_id' => $rows->isEmpty() ? $since : (int) $rows->last()->id, 'newest_id' => $newest],
            ])->header('ETag', $etag);
        });
    }

    public function traffic(Request $request, TrafficReport $report): Response
    {
        return $this->safe(function () use ($request, $report) {
            $hours = max(1, min(168, (int) $request->query('hours', 24)));
            $step = (int) $request->query('step', $hours <= 6 ? 1 : ($hours <= 24 ? 5 : 60));

            return response()->json(['success' => true, 'data' => [
                'available' => $report->available(),
                'last_rolled_at' => $report->lastRolledAt()?->toIso8601String(),
                'series' => $report->series($hours, $step),
                'top_rules' => $report->topRules($hours, 10),
            ]]);
        });
    }

    /** Lift the bans on an address, as written in the ban list. */
    public function liftBan(Request $request, BanStore $bans): Response
    {
        return $this->safe(function () use ($request, $bans) {
            $address = $request->input('address');

            if (!is_string($address) || BanStore::normalise($address, true) === null) {
                return response()->json(['success' => false, 'message' => 'That is not an IP address or range.'], 422);
            }

            $lifted = $bans->unban($address);

            if ($lifted > 0) {
                Log::info('Threat detection: a ban was lifted from the dashboard', ['address' => $address, 'user' => $request->user()?->getAuthIdentifier()]);
            }

            return response()->json(['success' => true, 'data' => ['lifted' => $lifted]]);
        });
    }

    /** Pause or resume enforcement. Detection and recording go on either way. */
    public function enforcement(Request $request, EnforcementState $state): Response
    {
        return $this->safe(function () use ($request, $state) {
            $action = $request->input('action');

            if (!in_array($action, ['pause', 'resume'], true)) {
                return response()->json(['success' => false, 'message' => 'The action is pause or resume.'], 422);
            }

            if ($action === 'pause') {
                $minutes = filter_var($request->input('minutes', 60), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 1440]]);

                if ($minutes === false) {
                    return response()->json(['success' => false, 'message' => 'minutes is a whole number from 1 to 1440.'], 422);
                }

                $state->pause($minutes * 60);
            } else {
                $state->resume();
            }

            Log::warning('Threat detection: enforcement was ' . ($action === 'pause' ? 'paused' : 'resumed') . ' from the dashboard', ['user' => $request->user()?->getAuthIdentifier()]);

            return response()->json(['success' => true, 'data' => ['paused' => $state->isPaused()]]);
        });
    }

    private function activeBans(BanStore $bans): int
    {
        try {
            return $bans->activeCount();
        } catch (\Throwable) {
            return 0;
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function banRow(\stdClass $row): array
    {
        $expires = $row->expires_at === null ? null : Carbon::parse($row->expires_at);

        return [
            'address' => $row->address,
            'source' => $row->source,
            'reason' => $row->reason,
            'expires_at' => $expires?->toIso8601String(),
            'seconds_left' => $expires === null ? null : max(0, (int) now()->diffInSeconds($expires, false)),
        ];
    }

    private function safe(\Closure $callback): Response
    {
        try {
            $response = $callback();
        } catch (\Throwable $e) {
            Log::error('Threat detection API error: ' . $e->getMessage());

            $response = response()->json(['success' => false, 'message' => 'The query failed. Have the migrations been run?'], 500);
        }

        // These carry attacker-controlled strings; see ThreatLogController.
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        $response->headers->set('Cache-Control', 'no-cache, private');

        return $response;
    }
}
