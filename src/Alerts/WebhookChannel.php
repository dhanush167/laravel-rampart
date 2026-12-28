<?php

namespace Dhanush167\ThreatDetection\Alerts;

use Illuminate\Support\Facades\Http;

/**
 * Any HTTPS endpoint, with the body signed.
 *
 * The receiver has to be able to tell this from somebody else's request to the
 * same URL. Each request carries
 *
 *     X-Threat-Detection-Signature: t=<unix time>,v1=<hex HMAC-SHA256>
 *
 * where the HMAC is over "<time>.<body>" with the shared secret. The time is in
 * what is signed, so a captured request cannot be replayed later by someone who
 * does not have the secret: the receiver rejects a time that is not recent. To
 * verify, recompute the HMAC from the raw body and compare in constant time.
 */
final class WebhookChannel extends Channel
{
    public function name(): string
    {
        return 'webhook';
    }

    public function configured(): bool
    {
        return (string) $this->setting('url', '') !== '';
    }

    public function send(Alert $alert): void
    {
        $body = (string) json_encode(['event' => $alert->type] + $alert->toArray() + ['application' => (string) config('app.name', 'Laravel')], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);

        $headers = ['X-Threat-Detection-Event' => $alert->type, 'User-Agent' => 'laravel-threat-detection'];

        $secret = (string) $this->setting('secret', '');

        if ($secret !== '') {
            $headers['X-Threat-Detection-Signature'] = self::signature($secret, $body, now()->getTimestamp());
        }

        Http::timeout(3)->connectTimeout(2)->withHeaders($headers)->withBody($body, 'application/json')->post((string) $this->setting('url'))->throw();
    }

    /** The header value for a body at a time. Public so a receiver written in PHP can reuse it to verify. */
    public static function signature(string $secret, string $body, int $at): string
    {
        return "t={$at},v1=" . hash_hmac('sha256', "{$at}.{$body}", $secret);
    }

    /**
     * Whether a header is a valid signature of a body, made no longer ago than
     * `$tolerance` seconds.
     */
    public static function verify(string $secret, string $body, string $header, int $tolerance = 300): bool
    {
        if (preg_match('/^t=(\d+),v1=([0-9a-f]{64})$/', $header, $m) !== 1) {
            return false;
        }

        if (abs(now()->getTimestamp() - (int) $m[1]) > $tolerance) {
            return false;
        }

        return hash_equals(hash_hmac('sha256', "{$m[1]}.{$body}", $secret), $m[2]);
    }
}
