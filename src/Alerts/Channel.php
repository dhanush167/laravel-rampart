<?php

namespace Dhanush167\ThreatDetection\Alerts;

/**
 * What every channel shares: reading its own settings, and the severity floor.
 */
abstract class Channel implements AlertChannel
{
    /** The settings under `alerts.<name>`. */
    protected function setting(string $key, mixed $default = null): mixed
    {
        return config("threat-detection.alerts.{$this->name()}.{$key}", $default);
    }

    public function accepts(Alert $alert): bool
    {
        // A digest is a periodic summary, not an alarm, so it is not held to the
        // severity floor that keeps a channel quiet.
        if ($alert->type === 'digest') {
            return true;
        }

        $floor = Alert::SEVERITIES[(string) $this->setting('min_severity', 'medium')] ?? Alert::SEVERITIES['medium'];

        return $alert->rank() >= $floor;
    }

    /** One line, for a subject or a chat message. */
    protected function line(Alert $alert): string
    {
        return strtoupper($alert->severity) . ': ' . $alert->title;
    }
}
