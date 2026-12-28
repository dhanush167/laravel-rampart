<?php

namespace Dhanush167\ThreatDetection\Detection;

/**
 * Cuts one request segment into the overlapping windows that are scanned.
 *
 * Scanning only a segment's first 8 KB let filler in front of a payload move it
 * out of sight. Each window is as small as that old cap was, so no regex sees
 * more input than before, and neighbouring windows overlap so a payload on a
 * boundary is still whole in one of them. The number of windows is bounded,
 * which bounds the total work; a segment beyond the budget is reported by the
 * caller rather than passed in silence.
 */
final class ScanWindows
{
    public const SCAN_WINDOW_BYTES = 8000;

    public const SCAN_WINDOW_OVERLAP = 512;

    public const SCAN_MAX_WINDOWS = 8;

    /**
     * How many bytes of one segment the scan can read: what a segment may hold
     * before part of it goes unread.
     */
    public static function budget(): int
    {
        $size = max(1000, (int) config('threat-detection.scan.window_bytes', self::SCAN_WINDOW_BYTES));
        $overlap = min(max(0, (int) config('threat-detection.scan.window_overlap', self::SCAN_WINDOW_OVERLAP)), intdiv($size, 2));
        $max = max(1, (int) config('threat-detection.scan.max_windows', self::SCAN_MAX_WINDOWS));

        return ($max - 1) * ($size - $overlap) + $size;
    }

    /**
     * @param  string  $payload  one encoded request segment
     * @return array{0: array<int, string>, 1: bool} The windows, and whether the
     *                                               segment was longer than the
     *                                               budget allows for
     */
    public static function split(string $payload): array
    {
        $size = max(1000, (int) config('threat-detection.scan.window_bytes', self::SCAN_WINDOW_BYTES));
        $overlap = min(max(0, (int) config('threat-detection.scan.window_overlap', self::SCAN_WINDOW_OVERLAP)), intdiv($size, 2));
        $max = max(1, (int) config('threat-detection.scan.max_windows', self::SCAN_MAX_WINDOWS));

        $length = strlen($payload);

        if ($length <= $size) {
            return [[$payload], false];
        }

        $step = $size - $overlap;
        $windows = [];

        for ($offset = 0; count($windows) < $max; $offset += $step) {
            $windows[] = substr($payload, $offset, $size);

            if ($offset + $size >= $length) {
                return [$windows, false];
            }
        }

        return [$windows, true];
    }
}
