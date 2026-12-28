<?php

namespace Dhanush167\ThreatDetection\Limits;

/**
 * DNS through the system resolver.
 *
 * Slow when a resolver is slow, and PHP offers no per-call timeout, which is why
 * BotVerifier never asks in the request path: it asks after the response has
 * been sent, once per address per day.
 */
final class SystemDnsLookup implements DnsLookup
{
    public function reverse(string $ip): ?string
    {
        $host = @gethostbyaddr($ip);

        // gethostbyaddr answers with the address itself, or false, when there is no name.
        return is_string($host) && $host !== '' && $host !== $ip ? strtolower($host) : null;
    }

    public function forward(string $host): array
    {
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        $addresses = [];

        foreach (is_array($records) ? $records : [] as $record) {
            $address = $record['ip'] ?? $record['ipv6'] ?? null;

            if (is_string($address)) {
                $addresses[] = $address;
            }
        }

        return $addresses;
    }
}
