<?php

namespace Dhanush167\ThreatDetection\Console\Commands\Concerns;

use Illuminate\Console\Command;
use Illuminate\Support\Carbon;

/**
 * Reads "30m", "12h", "14d", "2w" or a date from a command option.
 *
 * @mixin Command
 */
trait ParsesDurations
{
    /**
     * An option as text, or null when it was not given (or was given as a bare
     * flag). A number counts: a command run from code can be handed an int.
     */
    protected function text(string $name): ?string
    {
        $value = $this->option($name);

        return is_scalar($value) && !is_bool($value) && (string) $value !== '' ? (string) $value : null;
    }

    /** An argument as text; empty when it is missing or not a scalar. */
    protected function argText(string $name): string
    {
        $value = $this->argument($name);

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * The moment an option names: a length from now, or a date in the future.
     *
     * @return Carbon|null|false null when the option was not given, false when it cannot be read or is already past
     */
    protected function moment(string $option): Carbon|null|false
    {
        $value = $this->text($option);

        if ($value === null) {
            return null;
        }

        if (preg_match('/^(\d+)\s*([mhdw])$/i', trim($value), $m) === 1) {
            $amount = (int) $m[1];

            return match (strtolower($m[2])) {
                'm' => now()->addMinutes($amount),
                'h' => now()->addHours($amount),
                'd' => now()->addDays($amount),
                default => now()->addWeeks($amount),
            };
        }

        try {
            $date = Carbon::parse($value);
        } catch (\Throwable) {
            return false;
        }

        return $date->isPast() ? false : $date;
    }
}
