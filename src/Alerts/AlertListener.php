<?php

namespace Dhanush167\ThreatDetection\Alerts;

use Dhanush167\ThreatDetection\Events\IpBanned;
use Dhanush167\ThreatDetection\Events\LoginAbuseDetected;
use Dhanush167\ThreatDetection\Events\ThreatDetected;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Turns the firewall's events into alerts.
 *
 * It listens to events the application is in the middle of (a ban made during a
 * request, a login attempt), so like the login listener it builds nothing in a
 * constructor and swallows every error: an alerting fault must never be the
 * reason a request or a login fails.
 *
 * The text of an alert is the package's own words and an address. Never a
 * username, never a payload.
 */
final class AlertListener
{
    use LogsQuietly;

    public function banned(IpBanned $event): void
    {
        $this->guard(function () use ($event): void {
            $until = $event->ban->expiresAt === null ? 'no end' : gmdate('Y-m-d H:i', $event->ban->expiresAt) . ' UTC';

            app(AlertDispatcher::class)->dispatch(new Alert(
                'ban',
                $event->ban->source === 'manual' ? 'low' : 'medium',
                'Address banned: ' . $event->ban->address,
                (string) ($event->ban->reason ?? 'Banned.'),
                array_filter([
                    'Address' => $event->ban->address,
                    'Until' => $until,
                    'Source' => $event->ban->source,
                    'Reference' => $event->requestId,
                ]),
                'ban',
            ));
        });
    }

    public function loginAbuse(LoginAbuseDetected $event): void
    {
        $this->guard(function () use ($event): void {
            [$title, $severity] = match ($event->kind) {
                'credential_stuffing' => ['Credential stuffing from ' . $event->ipAddress, 'high'],
                'distributed' => ['A distributed attack on one account', 'medium'],
                default => ['Brute force from ' . $event->ipAddress, 'medium'],
            };

            app(AlertDispatcher::class)->dispatch(new Alert(
                'abuse',
                $severity,
                $title,
                $event->kind === 'distributed'
                    ? 'Many addresses are failing to log in as the same account. Nobody has been locked out, because locking the account would let the attacker lock out its owner. Consider warning the account holder.'
                    : ($event->enforced ? 'Login attempts from this address are locked out for a while.' : 'Monitor mode: nothing was refused, but enforcement would have locked this address out.'),
                ['Address' => $event->ipAddress, 'Kind' => $event->kind, 'Enforced' => $event->enforced ? 'yes' : 'no', 'Reference' => $event->requestId],
                'abuse:' . $event->kind,
            ));
        });
    }

    /** A high-severity detection. Slack has its own path for these, so only the other channels take it. */
    public function detected(ThreatDetected $event): void
    {
        $this->guard(function () use ($event): void {
            if (($event->threatLevel ?? '') !== 'high') {
                return;
            }

            $log = $event->threatLog;
            $path = (string) (parse_url((string) ($log['url'] ?? ''), PHP_URL_PATH) ?: '/');

            app(AlertDispatcher::class)->dispatch(new Alert(
                'detection',
                'high',
                (string) ($log['type'] ?? 'Threat detected'),
                'A high-severity detection was recorded.',
                array_filter([
                    'Address' => (string) ($event->ipAddress ?? ''),
                    'Path' => mb_substr($path, 0, 120),
                    'Action' => (string) ($log['action_taken'] ?? ''),
                    'Reference' => isset($log['request_id']) ? (string) $log['request_id'] : null,
                ]),
                'detection:' . (string) ($log['type'] ?? ''),
            ));
        });
    }

    private function guard(callable $work): void
    {
        try {
            $work();
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: an alert could not be built: ' . $e->getMessage());
        }
    }
}
