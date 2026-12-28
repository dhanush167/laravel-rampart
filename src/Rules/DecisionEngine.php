<?php

namespace Dhanush167\ThreatDetection\Rules;

/**
 * Turns what was found into an anomaly score.
 *
 * Each distinct finding adds a weight by its severity, in the manner of the
 * OWASP Core Rule Set: with the defaults a single high-severity finding (5)
 * reaches the threshold on its own, two medium ones (3 + 3) do, and one medium
 * does not. Several lows (2 each) take three to get there.
 *
 * Weights and threshold are configuration (`scoring.*`), and a nonsense value
 * falls back to the default rather than turning scoring off or making every
 * request an attack.
 *
 * Nothing here acts on the score. It says what a request is worth; whether that
 * is a reason to refuse it is for the layer above.
 */
final class DecisionEngine
{
    private const DEFAULT_WEIGHTS = ['high' => 5, 'medium' => 3, 'low' => 2];

    private const DEFAULT_THRESHOLD = 5;

    /**
     * @param  array<int, array{0: string, 1: string, 2: string, 3: string}>  $findings  [label, level, source, type]
     * @param  array<string, array<int, int>>  $ruleIdsByLabel
     * @param  (callable(array<int, int>): int)|null  $paranoiaOf  the least paranoid (most precise) of a set of rule ids
     * @param  int  $blockLevel  the noisiest paranoia level allowed to count towards a block (4 = all)
     */
    public function decide(array $findings, array $ruleIdsByLabel, string $requestId, ?callable $paranoiaOf = null, int $blockLevel = 4, ?callable $exposureOnly = null): Decision
    {
        $weights = $this->weights();
        $score = 0;
        $blockScore = 0;
        $weakBlock = 0;
        $ids = [];
        $counted = [];
        $seen = [];

        foreach ($findings as [$label, $level, $source, $type]) {
            // One finding is counted once however many segments it appeared in.
            if (isset($seen[$type])) {
                continue;
            }

            $seen[$type] = true;
            $score += $weights[$level] ?? 0;
            $counted[] = [$type, $level];

            // A finding may block if the most precise rule behind it is within the
            // level. One with no rule behind it (a probe, an upload) is precise.
            if ($paranoiaOf === null || $blockLevel >= 4 || ($ruleIdsByLabel[$label] ?? []) === [] || $paranoiaOf($ruleIdsByLabel[$label]) <= $blockLevel) {
                // A User-Agent says what the client says it is. A scripted client,
                // a headless browser or a crawler is worth recording and worth
                // adding to the score, but never worth refusing on its own: it is
                // the weakest evidence there is, and monitoring tools and API
                // clients look exactly like this. It counts towards a block only
                // when something else already does.
                //
                // A credential in the request (a password, a token, an API key) is
                // the same: it says the client may be leaking a secret, not that it
                // is attacking. An API that takes ?access_token= or a customer who
                // pastes "password=..." into a message would otherwise be refused.
                if (($source === 'user-agent' && $level !== 'high')
                    || ($exposureOnly !== null && ($ruleIdsByLabel[$label] ?? []) !== [] && $exposureOnly($ruleIdsByLabel[$label]))) {
                    $weakBlock += $weights[$level] ?? 0;
                } else {
                    $blockScore += $weights[$level] ?? 0;
                }
            }

            foreach ($ruleIdsByLabel[$label] ?? [] as $id) {
                $ids[$id] = $id;
            }
        }

        ksort($ids);

        // Corroborated: the weak evidence counts, because it is no longer alone.
        $blockScore += $blockScore > 0 ? $weakBlock : 0;

        return new Decision($score, array_values($ids), $this->threshold(), $requestId, $counted, $blockScore);
    }

    /**
     * @return array{high: int, medium: int, low: int}
     */
    public function weights(): array
    {
        $configured = config('threat-detection.scoring.weights');
        $weights = self::DEFAULT_WEIGHTS;

        if (is_array($configured)) {
            foreach (array_keys($weights) as $level) {
                $value = filter_var($configured[$level] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 100]]);

                if ($value !== false) {
                    $weights[$level] = $value;
                }
            }
        }

        return $weights;
    }

    public function threshold(): int
    {
        $value = filter_var(config('threat-detection.scoring.threshold', self::DEFAULT_THRESHOLD), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return $value === false ? self::DEFAULT_THRESHOLD : $value;
    }
}
