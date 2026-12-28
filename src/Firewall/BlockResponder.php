<?php

namespace Dhanush167\ThreatDetection\Firewall;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as IlluminateResponse;
use Symfony\Component\HttpFoundation\Response;

/**
 * What a refused client is shown.
 *
 * A reference number and nothing else. Never the rule that fired, never the
 * score, never any part of the payload: each of those tells an attacker how to
 * change the request until it gets through, and a legitimate user can do nothing
 * with them. The reference is the one thing they can give you, because it is
 * stored with every row the request wrote.
 *
 * To answer differently (a redirect, a challenge page), extend this class and
 * bind yours in the container: `$this->app->singleton(BlockResponder::class, ...)`.
 * Override `respond()` for a refused attack and `limited()` for "too many requests".
 */
class BlockResponder
{
    /**
     * "Too many requests": the same page and the same rule (a reference, nothing
     * else), with the status and wording of `limits.response` (429 by default)
     * and always a Retry-After, which is the one thing a well-behaved client needs.
     */
    public function limited(Request $request, string $requestId, int $retryAfter): Response
    {
        $status = filter_var(config('threat-detection.limits.response.status', 429), FILTER_VALIDATE_INT, ['options' => ['min_range' => 400, 'max_range' => 599]]);
        $message = config('threat-detection.limits.response.message', 'Too many requests.');

        return $this->render($request, $requestId, max(1, $retryAfter), $status === false ? 429 : $status, is_string($message) && $message !== '' ? $message : 'Too many requests.');
    }

    /**
     * The refusal of an attack. Its signature is part of what an application may
     * override, so it does not change; `limited()` is overridden separately.
     */
    public function respond(Request $request, string $requestId, ?int $retryAfter = null): Response
    {
        return $this->render($request, $requestId, $retryAfter, $this->status(), $this->message());
    }

    private function render(Request $request, string $requestId, ?int $retryAfter, int $status, string $message): Response
    {
        $headers = [
            'X-Firewall-Request-Id' => $requestId,
            'Cache-Control' => 'no-store, private',
            'X-Content-Type-Options' => 'nosniff',
        ];

        if ($retryAfter !== null && $retryAfter > 0) {
            $headers['Retry-After'] = (string) $retryAfter;
        }

        // The response classes directly, not the response() helper: the helper's
        // factory needs the view engine, and starting that cost about half a
        // millisecond of every refusal even when the answer is JSON.
        if ($request->expectsJson() || $request->isJson()) {
            return new JsonResponse(['message' => $message, 'request_id' => $requestId], $status, $headers);
        }

        return new IlluminateResponse($this->html($message, $requestId, $status), $status, $headers + ['Content-Type' => 'text/html; charset=UTF-8']);
    }

    private function status(): int
    {
        $status = filter_var(config('threat-detection.firewall.response.status', 403), FILTER_VALIDATE_INT, ['options' => ['min_range' => 400, 'max_range' => 599]]);

        return $status === false ? 403 : $status;
    }

    private function message(): string
    {
        $message = config('threat-detection.firewall.response.message', 'Request blocked.');

        return is_string($message) && $message !== '' ? $message : 'Request blocked.';
    }

    private function html(string $message, string $requestId, int $status): string
    {
        $view = config('threat-detection.firewall.response.view');

        // The application's own page if it named one, the package's if not, and
        // plain text if neither can be rendered: a block page that throws would
        // turn a refusal into a 500, which is exactly what must not happen here.
        foreach ([is_string($view) && $view !== '' ? $view : null, 'threat-detection::blocked'] as $name) {
            if ($name === null) {
                continue;
            }

            try {
                // The view name is the application's, so it is whatever it says.
                $views = app('view');

                if ($views->exists($name)) {
                    return $views->make($name, ['requestId' => $requestId, 'message' => $message, 'status' => $status])->render();
                }
            } catch (\Throwable) {
                continue;
            }
        }

        return htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . ' Reference: ' . htmlspecialchars($requestId, ENT_QUOTES, 'UTF-8');
    }
}
