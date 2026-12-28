<?php

namespace Dhanush167\ThreatDetection\Alerts;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Jobs\SendAlert;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Gets an alert to the channels that want it, without ever being the reason a
 * request is slow or fails.
 *
 *  - **Never in the request.** It is sent after the response (or from the queue,
 *    when the queue is on), so a slow chat service or a mail server that is down
 *    costs the visitor nothing.
 *  - **Throttled by kind.** A botnet is many addresses and each is its own alert;
 *    left alone that is a message per address. After `throttle.limit` alerts of
 *    one kind to one channel in `throttle.window` seconds the rest are dropped,
 *    and the first one dropped is replaced by a single notice saying so: an
 *    alerting system that goes quiet without saying it has is worse than one that
 *    is noisy.
 *  - **Fails open and says little.** A channel that throws is logged and skipped.
 *    The message is cleaned first: an HTTP client's exception names the URL, and
 *    a webhook URL is a credential.
 */
final class AlertDispatcher
{
    use LogsQuietly;

    /** @var array<int, AlertChannel>|null */
    private ?array $channels = null;

    /** @return array<int, AlertChannel> */
    public function channels(): array
    {
        return $this->channels ??= [new SlackChannel, new WebhookChannel, new MailChannel];
    }

    /** @return array<int, string> the names of the channels that could send, never their addresses or secrets */
    public function configuredChannels(): array
    {
        return array_values(array_map(
            static fn (AlertChannel $channel): string => $channel->name(),
            array_filter($this->channels(), static fn (AlertChannel $channel): bool => $channel->configured())
        ));
    }

    /**
     * @param  bool  $now  send here and now rather than after the response: for a command, which has no response
     */
    public function dispatch(Alert $alert, bool $now = false): void
    {
        try {
            if (!in_array($alert->type, (array) config('threat-detection.alerts.on', ['ban', 'abuse', 'digest']), true)) {
                return;
            }

            foreach ($this->channels() as $channel) {
                // Each on its own, so a queue that is down for one channel's job
                // does not stop the alert reaching the others.
                try {
                    if (!$channel->configured() || !$channel->accepts($alert)) {
                        continue;
                    }

                    $verdict = $this->throttle($channel, $alert);

                    if ($verdict !== 'drop') {
                        $this->deliver($channel, $verdict === 'notice' ? $this->suppressionNotice($alert) : $alert, $now);
                    }
                } catch (\Throwable $e) {
                    self::logQuietly('error', "Threat detection: the {$channel->name()} alert could not be dispatched: " . $this->clean($e->getMessage()));
                }
            }
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: an alert could not be dispatched: ' . $this->clean($e->getMessage()));
        }
    }

    /**
     * Send to one channel, here. Throws when the channel does, for the queue to retry.
     */
    public function sendTo(string $channelName, Alert $alert): void
    {
        foreach ($this->channels() as $channel) {
            if ($channel->name() === $channelName) {
                $channel->send($alert);

                return;
            }
        }
    }

    /** What an exception's message says, without the secrets it may carry. */
    public function clean(string $message): string
    {
        $secrets = [
            config('threat-detection.notifications.slack_webhook'),
            config('threat-detection.alerts.webhook.url'),
            config('threat-detection.alerts.webhook.secret'),
        ];

        foreach ($secrets as $secret) {
            if (is_string($secret) && $secret !== '') {
                $message = str_replace($secret, '[redacted]', $message);
            }
        }

        // Anything else that looks like a URL: a webhook's path is the secret.
        return mb_substr((string) preg_replace('~https?://[^\s"\']+~i', '[url]', $message), 0, 300);
    }

    private function deliver(AlertChannel $channel, Alert $alert, bool $now): void
    {
        if (config('threat-detection.queue.enabled', false)) {
            $job = new SendAlert($channel->name(), $alert->toArray());
            $connection = config('threat-detection.queue.connection');

            if ($connection) {
                $job->onConnection($connection);
            }

            dispatch($job->onQueue(config('threat-detection.queue.queue', 'default')));

            return;
        }

        if ($now) {
            $this->sendQuietly($channel, $alert);

            return;
        }

        app()->terminating(fn () => $this->sendQuietly($channel, $alert));
    }

    private function sendQuietly(AlertChannel $channel, Alert $alert): void
    {
        try {
            $channel->send($alert);
        } catch (\Throwable $e) {
            self::logQuietly('error', "Threat detection: the {$channel->name()} alert could not be sent: " . $this->clean($e->getMessage()));
        }
    }

    /**
     * @return string 'send', 'notice' (the first one over the limit) or 'drop'
     */
    private function throttle(AlertChannel $channel, Alert $alert): string
    {
        // A summary and a notice about suppression are not what the throttle is for.
        if ($alert->type === 'digest') {
            return 'send';
        }

        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null) {
            return 'send';
        }

        $limit = max(1, (int) config('threat-detection.alerts.throttle.limit', 5));
        $window = max(1, (int) config('threat-detection.alerts.throttle.window', 600));
        $count = $counters->hit("alert:{$channel->name()}:{$alert->throttleKey()}", $window);

        if ($count <= $limit) {
            return 'send';
        }

        // Counted for the digest to report.
        $counters->hit('alerts-suppressed', 3600);

        return $count === $limit + 1 ? 'notice' : 'drop';
    }

    private function suppressionNotice(Alert $alert): Alert
    {
        $window = max(1, (int) config('threat-detection.alerts.throttle.window', 600));

        return new Alert(
            $alert->type,
            $alert->severity,
            'More alerts like this are being held back',
            "More than the limit of {$alert->type} alerts arrived within " . round($window / 60, 1) . ' minutes, so the rest are dropped until that window ends. The detections themselves are still recorded and are in the dashboard.',
            ['Kind' => $alert->throttleKey()],
            $alert->throttleKey(),
        );
    }
}
