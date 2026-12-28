<?php

namespace Dhanush167\ThreatDetection\Http\Controllers;

use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Stats\TrafficReport;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Response;

/**
 * Prometheus metrics, for the monitoring you already run.
 *
 * Closed three ways. It does not exist (404) unless `metrics.enabled`; it does
 * not exist either while no token is set, so switching it on without a token
 * cannot expose it; and with a token it answers only a matching bearer token,
 * and, when `metrics.allowed_ips` is not empty, only those addresses.
 *
 * What it says is counts and the firewall's mode. No address, path, username or
 * payload is ever a label, and the rules are bounded to the twenty most frequent,
 * so a scanner cannot make the metric set grow.
 */
class MetricsController extends Controller
{
    public function show(Request $request, TrafficReport $report, BanStore $bans, EnforcementState $state): Response
    {
        $token = (string) config('threat-detection.metrics.token', '');

        if (!filter_var(config('threat-detection.metrics.enabled', false), FILTER_VALIDATE_BOOLEAN) || $token === '') {
            abort(404);
        }

        $allowed = array_values(array_filter((array) config('threat-detection.metrics.allowed_ips', []), 'is_string'));

        if ($allowed !== [] && !IpUtils::checkIp(app(ThreatDetectionService::class)->clientIp($request), $allowed)) {
            abort(404);
        }

        $given = (string) $request->bearerToken();

        // Hashed first, so the comparison takes the same time whatever was sent.
        if ($given === '' || !hash_equals(hash('sha256', $token), hash('sha256', $given))) {
            return response('Unauthorized', 401, ['WWW-Authenticate' => 'Bearer', 'Cache-Control' => 'no-store']);
        }

        return response($this->render($report, $bans, $state), 200, [
            'Content-Type' => 'text/plain; version=0.0.4; charset=utf-8',
            'Cache-Control' => 'no-store',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    private function render(TrafficReport $report, BanStore $bans, EnforcementState $state): string
    {
        $totals = $report->totals();
        $lines = [];

        $counters = [
            'requests' => 'Requests the firewall saw',
            'detected' => 'Requests with at least one detection',
            'blocked' => 'Requests refused because of their score',
            'banned' => 'Requests refused because the address is banned',
            'limited' => 'Requests refused by a rate limit',
            'would_block' => 'Requests that enforcement would have refused (monitor mode)',
        ];

        foreach ($counters as $measure => $help) {
            $name = "threat_detection_{$measure}_total";
            $lines[] = "# HELP {$name} {$help}, since statistics began.";
            $lines[] = "# TYPE {$name} counter";
            $lines[] = "{$name} " . ($totals[$measure] ?? 0);
        }

        $rules = [];

        foreach ($totals as $dimension => $count) {
            if (str_starts_with((string) $dimension, 'rule:')) {
                $rules[(int) substr((string) $dimension, 5)] = $count;
            }
        }

        arsort($rules);

        $lines[] = '# HELP threat_detection_rule_hits_total Times each of the twenty most frequent rules fired.';
        $lines[] = '# TYPE threat_detection_rule_hits_total counter';

        foreach (array_slice($rules, 0, 20, true) as $id => $count) {
            $lines[] = "threat_detection_rule_hits_total{rule=\"{$id}\"} {$count}";
        }

        $configured = $state->configured();
        $paused = $configured === 'enforce' && $state->isPaused();

        $lines[] = '# HELP threat_detection_active_bans Addresses banned right now.';
        $lines[] = '# TYPE threat_detection_active_bans gauge';
        $lines[] = 'threat_detection_active_bans ' . $this->activeBans($bans);

        $lines[] = '# HELP threat_detection_mode The firewall mode in effect (1 for the one that is).';
        $lines[] = '# TYPE threat_detection_mode gauge';

        foreach (['off', 'monitor', 'enforce'] as $mode) {
            $lines[] = "threat_detection_mode{mode=\"{$mode}\"} " . (($paused ? 'monitor' : $configured) === $mode ? 1 : 0);
        }

        $lines[] = '# HELP threat_detection_enforcement_paused 1 while enforcement is paused by the emergency stop.';
        $lines[] = '# TYPE threat_detection_enforcement_paused gauge';
        $lines[] = 'threat_detection_enforcement_paused ' . ($paused ? 1 : 0);

        $rolled = $report->lastRolledAt();

        $lines[] = '# HELP threat_detection_last_rollup_timestamp_seconds When statistics were last written. Alert when this stops advancing: the scheduler is not running.';
        $lines[] = '# TYPE threat_detection_last_rollup_timestamp_seconds gauge';
        $lines[] = 'threat_detection_last_rollup_timestamp_seconds ' . ($rolled?->getTimestamp() ?? 0);

        return implode("\n", $lines) . "\n";
    }

    private function activeBans(BanStore $bans): int
    {
        try {
            return $bans->activeCount();
        } catch (\Throwable) {
            return 0;
        }
    }
}
