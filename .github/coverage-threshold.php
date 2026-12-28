<?php

/*
 * Fails the build when line coverage drops below a threshold.
 *
 * Usage: php .github/coverage-threshold.php coverage/clover.xml 80
 */

$file = $argv[1] ?? 'coverage/clover.xml';
$threshold = (float) ($argv[2] ?? 80);

if (!is_file($file)) {
    fwrite(STDERR, "Coverage report not found: {$file}\n");
    exit(2);
}

$xml = simplexml_load_file($file);
$metrics = $xml?->project?->metrics;

if ($metrics === null || (int) $metrics['statements'] === 0) {
    fwrite(STDERR, "Coverage report has no statements.\n");
    exit(2);
}

$percent = (int) $metrics['coveredstatements'] / (int) $metrics['statements'] * 100;

printf("Line coverage: %.2f%% (threshold %.2f%%)\n", $percent, $threshold);

exit($percent + 0.00001 >= $threshold ? 0 : 1);
