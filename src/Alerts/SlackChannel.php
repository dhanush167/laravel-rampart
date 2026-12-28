<?php

namespace Dhanush167\ThreatDetection\Alerts;

use Illuminate\Support\Facades\Http;

/**
 * Slack, through the same incoming webhook the per-detection alert uses
 * (`notifications.slack_webhook`).
 *
 * Detections themselves are still alerted by the original path, so this channel
 * declines them: sending both would put each in the channel twice.
 */
final class SlackChannel extends Channel
{
    public function name(): string
    {
        return 'slack';
    }

    public function configured(): bool
    {
        // The same switch as before: an install that has a webhook but notifications off
        // must not start receiving messages because the package was upgraded.
        return filter_var(config('threat-detection.notifications.enabled', false), FILTER_VALIDATE_BOOLEAN)
            && (string) config('threat-detection.notifications.slack_webhook', '') !== '';
    }

    public function accepts(Alert $alert): bool
    {
        return $alert->type !== 'detection' && parent::accepts($alert);
    }

    public function send(Alert $alert): void
    {
        $fields = [];

        foreach ($alert->fields as $title => $value) {
            $fields[] = ['title' => self::escape((string) $title), 'value' => self::escape($value), 'short' => true];
        }

        Http::timeout(3)->connectTimeout(2)->post((string) config('threat-detection.notifications.slack_webhook'), [
            'username' => config('threat-detection.notifications.slack_username', 'ThreatBot'),
            'channel' => config('threat-detection.notifications.slack_channel', '#threat-alerts'),
            'text' => '*' . self::escape($this->line($alert)) . "*\n" . self::escape($alert->summary),
            'attachments' => [['color' => $alert->severity === 'high' ? 'danger' : 'warning', 'fields' => $fields]],
        ])->throw();
    }

    /**
     * Slack reads `&`, `<` and `>` as markup: `<!channel>` notifies everyone and
     * `<http://x|text>` renders a link that says anything. `&` first, so an entity
     * already in the text stays literal.
     */
    private static function escape(string $text): string
    {
        return str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], $text);
    }
}
