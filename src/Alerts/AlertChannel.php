<?php

namespace Dhanush167\ThreatDetection\Alerts;

/**
 * Somewhere an alert can be sent.
 */
interface AlertChannel
{
    public function name(): string;

    /** Whether it has what it needs to send (a URL, a recipient). */
    public function configured(): bool;

    /** Whether this alert is one it wants: by severity, and by kind. */
    public function accepts(Alert $alert): bool;

    /**
     * Send it. Throws when it could not be sent; the dispatcher logs that and
     * moves on, so a channel never has to be defensive about its own failure.
     */
    public function send(Alert $alert): void;
}
