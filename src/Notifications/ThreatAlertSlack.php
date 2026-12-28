<?php

namespace Dhanush167\ThreatDetection\Notifications;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Support\Facades\Http;

/**
 * A threat alert for a Slack incoming webhook.
 *
 * Posted as a plain webhook request. Laravel's own Slack notification channel
 * is not used: it lives in a separate package, and a webhook needs nothing
 * but the HTTP client.
 */
class ThreatAlertSlack
{
    use LogsQuietly;

    /**
     * @param  array<string, mixed>  $log  ip_address, url, type, threat_level, action_taken
     */
    public function __construct(protected array $log) {}

    /**
     * Post an alert to a Slack webhook.
     *
     * @param  array<string, mixed>  $data  ip_address, url, type, threat_level, action_taken
     */
    public static function send(string $webhookUrl, array $data): void
    {
        if (!self::withinRateLimit()) {
            return;
        }

        // A short, hard timeout. The default is 30 seconds, and this can run
        // in the request that triggered it: a slow or unreachable Slack must
        // not hold a visitor's page open.
        Http::timeout(3)->connectTimeout(2)->post($webhookUrl, (new self($data))->toWebhookPayload());
    }

    /**
     * At most notifications.max_per_minute alerts a minute, however many
     * detections there are.
     *
     * Detections are already deduplicated per address and type, but a botnet
     * is many addresses: without a cap every one of them is a webhook call, and
     * Slack's own limits then drop the alerts that mattered. The detections
     * themselves are unaffected; only the notification is skipped. Where no
     * counter is available, alerts are not capped.
     */
    private static function withinRateLimit(): bool
    {
        $max = (int) config('threat-detection.notifications.max_per_minute', 20);

        if ($max <= 0) {
            return true;
        }

        try {
            $count = CounterStoreFactory::resolveForEvents()?->hit('alerts:slack', 60);
        } catch (\Throwable) {
            return true;
        }

        if ($count === null || $count <= $max) {
            return true;
        }

        if ($count === $max + 1) {
            self::logQuietly('warning', "Threat detection: more than {$max} Slack alerts in a minute; the rest of this minute's alerts are skipped. The detections are still recorded.");
        }

        return false;
    }

    /**
     * The webhook payload.
     *
     * @return array<string, mixed>
     */
    public function toWebhookPayload(): array
    {
        $fields = [];

        foreach ($this->fieldValues() as $title => $value) {
            $fields[] = ['title' => $title, 'value' => $value, 'short' => true];
        }

        return [
            'username' => config('threat-detection.notifications.slack_username', 'ThreatBot'),
            'channel' => config('threat-detection.notifications.slack_channel', '#threat-alerts'),
            'text' => '@here *Threat Detected*',
            'attachments' => [
                [
                    'color' => 'warning',
                    'fields' => $fields,
                ],
            ],
        ];
    }

    /**
     * The alert's fields, ready for Slack.
     *
     * Slack reads `&`, `<` and `>` as markup in attachment fields: `<!channel>`
     * notifies everyone in the channel, and `<http://…|text>` renders a link
     * whose visible text says anything. The URL is the requester's, path and
     * all, so every value is escaped as Slack's documentation asks — `&`
     * first, so an entity already in the value stays literal.
     *
     * @return array<string, string>
     */
    private function fieldValues(): array
    {
        $log = $this->log;

        $fields = [
            'IP' => (string) ($log['ip_address'] ?? 'N/A'),
            'URL' => $this->sanitizeUrl((string) ($log['url'] ?? 'N/A')),
            'Type' => (string) ($log['type'] ?? 'Unknown'),
            'Level' => ucfirst((string) ($log['threat_level'] ?? 'low')),
            'Action' => (string) ($log['action_taken'] ?? 'N/A'),
        ];

        return array_map(
            static fn (string $value): string => str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], $value),
            $fields
        );
    }

    // Defang URL to prevent Slack auto-linking
    private function sanitizeUrl(string $url): string
    {
        $sanitized = preg_replace('/^https?:\/\//i', 'hxxp://', $url) ?? $url;

        return str_replace('.', '[.]', $sanitized);
    }
}
