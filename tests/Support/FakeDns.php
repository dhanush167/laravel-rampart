<?php

namespace Dhanush167\ThreatDetection\Tests\Support;

use Dhanush167\ThreatDetection\Limits\DnsLookup;

/** DNS answered from two arrays, counting how often it was asked, so no test touches a network. */
class FakeDns implements DnsLookup
{
    public int $asked = 0;

    /**
     * @param  array<string, string>  $reverse  address => host
     * @param  array<string, array<int, string>>  $forward  host => addresses
     */
    public function __construct(public array $reverse = [], public array $forward = [], public ?\Throwable $throws = null) {}

    /** A crawler whose DNS is exactly as the search engine publishes it. */
    public static function withGooglebot(string $ip = '66.249.66.1'): self
    {
        return new self([$ip => 'crawl-66-249-66-1.googlebot.com'], ['crawl-66-249-66-1.googlebot.com' => [$ip]]);
    }

    public function reverse(string $ip): ?string
    {
        $this->asked++;

        if ($this->throws !== null) {
            throw $this->throws;
        }

        return $this->reverse[$ip] ?? null;
    }

    public function forward(string $host): array
    {
        $this->asked++;

        return $this->forward[strtolower($host)] ?? [];
    }
}
