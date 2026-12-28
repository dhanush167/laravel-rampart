<?php

namespace Dhanush167\ThreatDetection\Limits;

/**
 * The two DNS questions that prove a crawler is who it says it is.
 *
 * A seam, so that tests never touch the network and an application behind an
 * unusual resolver can supply its own.
 */
interface DnsLookup
{
    /** The host name an address resolves back to, or null when it has none. */
    public function reverse(string $ip): ?string;

    /**
     * The addresses a host name resolves to.
     *
     * @return array<int, string>
     */
    public function forward(string $host): array;
}
