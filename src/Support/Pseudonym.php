<?php

namespace Dhanush167\ThreatDetection\Support;

/**
 * A short stand-in for a username or an email, for counter keys.
 *
 * Keyed with the application key. A plain hash of an email can be reversed by
 * hashing a list of likely emails, so whoever could read the cache (a shared
 * Redis, a backup of it) could tell who was being attacked. Without the key the
 * stand-in says nothing about who it stands for.
 */
final class Pseudonym
{
    public static function of(string $value): string
    {
        $key = config('app.key');

        return substr(hash_hmac('sha256', $value, is_string($key) && $key !== '' ? $key : 'threat-detection'), 0, 20);
    }
}
