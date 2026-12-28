<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Counters\CounterStoreFactory;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;

/**
 * An address walking the site.
 *
 * A scanner does not send an attack so much as a great many guesses, most of which
 * 404: it asks for /.env, /wp-admin, /phpmyadmin, /backup.zip in a row. None of
 * those requests is an attack on its own, and the pattern rules are right not to
 * treat them as one. The pattern is in the *count*. Two counters per address, each
 * in its own window:
 *
 *  - responses that were 404s (the app answered "no such page" over and over);
 *  - requests for paths on the probe list.
 *
 * Each reports `true` for the one request that crosses its threshold, so a
 * scanner is reported once, not on every request after.
 *
 * What another site's page made a visitor's browser ask for is counted apart from
 * what the address asked for itself: thirty broken images are not a scan. See
 * CrossSite.
 *
 * Counting is for the caller to gate: a verified crawler is not counted, and
 * nothing is counted unless the firewall is actually looking.
 */
final class ScannerWatch
{
    public function enabled(): bool
    {
        return filter_var(config('threat-detection.limits.scanners.enabled', true), FILTER_VALIDATE_BOOLEAN);
    }

    /** One more 404 from this address. True when this one crossed the threshold. */
    public function notFound(string $ip, bool $crossSite = false): bool
    {
        return $this->count($crossSite ? 'xs-nf' : 'nf', $ip, 'not_found', 30, 'window', 60);
    }

    /** One more request for a probe path. True when this one crossed the threshold. */
    public function probe(string $ip, bool $crossSite = false): bool
    {
        return $this->count($crossSite ? 'xs-pr' : 'pr', $ip, 'probes', 5, 'probe_window', 300);
    }

    private function count(string $kind, string $ip, string $limitKey, int $limitDefault, string $windowKey, int $windowDefault): bool
    {
        $counters = CounterStoreFactory::resolveForEvents();

        if ($counters === null) {
            return false;
        }

        $limit = $this->setting($limitKey, $limitDefault);
        $window = $this->setting($windowKey, $windowDefault);

        return $counters->hit("sw:{$kind}:" . ClientIpResolver::actorKey($ip), $window) === $limit;
    }

    private function setting(string $key, int $default): int
    {
        $value = filter_var(config("threat-detection.limits.scanners.{$key}", $default), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return $value === false ? $default : $value;
    }
}
