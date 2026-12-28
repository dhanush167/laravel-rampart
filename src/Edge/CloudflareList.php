<?php

namespace Dhanush167\ThreatDetection\Edge;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * One Cloudflare IP List, over the documented REST API.
 *
 *   GET    /accounts/{account}/rules/lists/{list}/items   cursor pagination, up to 500 a page
 *   POST   /accounts/{account}/rules/lists/{list}/items   a bare array of {ip, comment}; asynchronous
 *   DELETE /accounts/{account}/rules/lists/{list}/items   {"items": [{"id": ...}]}; asynchronous
 *
 * Cloudflare runs one bulk operation per account at a time, so a write made
 * while another is still running is refused. That is reported as `busy`, not as
 * a failure.
 *
 * The token goes in an Authorization header and nowhere else: not in a URL, not in
 * a message, not in a log.
 */
class CloudflareList
{
    private const BASE = 'https://api.cloudflare.com/client/v4';

    /** Pages of 500: a list can hold far less than this, so a loop that never ends is a bug in the answer, not a big list. */
    private const MAX_PAGES = 40;

    public function __construct(
        private readonly string $token,
        private readonly string $account,
        private readonly string $list,
    ) {
        // Both are put into a URL path, so they must be what Cloudflare issues: 32 hex characters.
        foreach (['account' => $account, 'list' => $list] as $name => $id) {
            if (preg_match('/^[a-f0-9]{32}$/i', $id) !== 1) {
                throw new EdgeException("The Cloudflare {$name} id is not 32 hexadecimal characters.");
            }
        }

        if ($token === '') {
            throw new EdgeException('There is no Cloudflare API token.');
        }
    }

    /**
     * @return array<int, array{id: string, ip: string, comment: string}>
     */
    public function items(): array
    {
        $items = [];
        $cursor = null;

        for ($page = 0; $page < self::MAX_PAGES; $page++) {
            $json = $this->check($this->http()->get($this->url(), array_filter(['per_page' => 500, 'cursor' => $cursor])));

            foreach ((array) ($json['result'] ?? []) as $item) {
                if (is_array($item) && isset($item['id'], $item['ip']) && is_string($item['id']) && is_string($item['ip'])) {
                    $items[] = ['id' => $item['id'], 'ip' => $item['ip'], 'comment' => is_string($item['comment'] ?? null) ? $item['comment'] : ''];
                }
            }

            $cursor = $json['result_info']['cursors']['after'] ?? null;

            if (!is_string($cursor) || $cursor === '') {
                return $items;
            }
        }

        throw new EdgeException('The Cloudflare list has more pages than expected; stopping rather than looping.');
    }

    /**
     * @param  array<int, array{ip: string, comment: string}>  $items
     */
    public function add(array $items): void
    {
        $this->check($this->http()->post($this->url(), array_values($items)));
    }

    /**
     * @param  array<int, string>  $ids
     */
    public function remove(array $ids): void
    {
        $this->check($this->http()->send('DELETE', $this->url(), [
            'json' => ['items' => array_map(static fn (string $id): array => ['id' => $id], array_values($ids))],
        ]));
    }

    private function http(): PendingRequest
    {
        return Http::withToken($this->token)->acceptJson()->timeout(10)->connectTimeout(5);
    }

    private function url(): string
    {
        return self::BASE . "/accounts/{$this->account}/rules/lists/{$this->list}/items";
    }

    /**
     * @return array<string, mixed>
     */
    private function check(Response $response): array
    {
        $json = $response->json();
        $json = is_array($json) ? $json : [];

        if ($response->successful() && ($json['success'] ?? false) === true) {
            return $json;
        }

        $messages = [];

        foreach ((array) ($json['errors'] ?? []) as $error) {
            if (is_array($error) && isset($error['message']) && is_string($error['message'])) {
                $messages[] = $error['message'];
            }
        }

        $text = mb_substr($messages === [] ? 'no detail given' : implode('; ', $messages), 0, 300);
        $busy = $response->status() !== 401 && $response->status() !== 403 && preg_match('/pending|in progress|bulk operation/i', $text) === 1;

        throw new EdgeException("Cloudflare answered {$response->status()}: {$text}", $busy);
    }
}
