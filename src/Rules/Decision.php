<?php

namespace Dhanush167\ThreatDetection\Rules;

/**
 * What the firewall concluded about one request.
 *
 * `score` is the anomaly score: the weights of what was found, added up. It is
 * the number a policy acts on (and the one stored as `anomaly_score`), kept
 * apart from `confidence_score`, which says how sure the detector is that
 * something is wrong rather than how much is wrong.
 *
 * A decision is made for every request that matched anything, before
 * deduplication or the logging floor: an attacker repeating one payload must
 * score on every request, not once in five minutes.
 */
final class Decision
{
    /**
     * What enforcement acts on: the score again, counting only the findings that
     * are allowed to cause a block (firewall.paranoia_level). The full score is
     * how much was found; this is how much of it is safe to refuse a request for.
     */
    public readonly int $blockScore;

    /**
     * @param  array<int, int>  $ruleIds  every rule and finding id that contributed
     * @param  array<int, array{0: string, 1: string}>  $findings  [type, level] of what was counted
     * @param  int|null  $blockScore  null when every finding may block, so it is the score
     */
    public function __construct(
        public readonly int $score,
        public readonly array $ruleIds,
        public readonly int $threshold,
        public readonly string $requestId,
        public readonly array $findings = [],
        ?int $blockScore = null,
    ) {
        $this->blockScore = $blockScore ?? $score;
    }

    /** Whether the whole score reaches the threshold at which a request counts as an attack. */
    public function exceedsThreshold(): bool
    {
        return $this->score >= $this->threshold;
    }

    /**
     * Whether enforcement should refuse this request: the part of the score that
     * is allowed to block reaches the threshold. A request can exceed the
     * threshold without this being true (it is noisy but not convincing).
     */
    public function shouldBlock(): bool
    {
        return $this->blockScore >= $this->threshold;
    }
}
