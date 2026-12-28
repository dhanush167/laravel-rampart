<?php

namespace Dhanush167\ThreatDetection\Tests\Unit;

use Dhanush167\ThreatDetection\Rules\Decision;
use Dhanush167\ThreatDetection\Rules\DecisionEngine;
use Dhanush167\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

class DecisionEngineTest extends TestCase
{
    /** @return array<int, array{0: string, 1: string, 2: string, 3: string}> */
    private function findings(string ...$levels): array
    {
        $out = [];

        foreach ($levels as $i => $level) {
            $out[] = ["Label {$i}", $level, 'middleware', "[middleware] Label {$i}"];
        }

        return $out;
    }

    #[Test]
    public function one_high_finding_reaches_the_threshold_alone_and_one_medium_does_not(): void
    {
        $engine = new DecisionEngine;

        $this->assertTrue($engine->decide($this->findings('high'), [], 'r')->exceedsThreshold());
        $this->assertFalse($engine->decide($this->findings('medium'), [], 'r')->exceedsThreshold());
        $this->assertFalse($engine->decide($this->findings('low'), [], 'r')->exceedsThreshold());
    }

    #[Test]
    public function two_mediums_reach_it_and_three_lows_are_needed(): void
    {
        $engine = new DecisionEngine;

        $this->assertTrue($engine->decide($this->findings('medium', 'medium'), [], 'r')->exceedsThreshold());
        $this->assertFalse($engine->decide($this->findings('low', 'low'), [], 'r')->exceedsThreshold());
        $this->assertTrue($engine->decide($this->findings('low', 'low', 'low'), [], 'r')->exceedsThreshold());
    }

    #[Test]
    public function the_score_is_the_sum_of_the_weights(): void
    {
        $decision = (new DecisionEngine)->decide($this->findings('high', 'medium', 'low'), [], 'req');

        $this->assertSame(5 + 3 + 2, $decision->score);
        $this->assertSame('req', $decision->requestId);
        $this->assertSame(5, $decision->threshold);
    }

    #[Test]
    public function a_finding_is_counted_once_however_many_segments_it_appeared_in(): void
    {
        $same = ['SQL Injection UNION', 'high', 'middleware', '[middleware] SQL Injection UNION'];

        $decision = (new DecisionEngine)->decide([$same, $same, $same], [], 'r');

        $this->assertSame(5, $decision->score);
        $this->assertCount(1, $decision->findings);
    }

    #[Test]
    public function the_same_label_from_two_sources_is_two_findings(): void
    {
        $decision = (new DecisionEngine)->decide([
            ['X', 'medium', 'middleware', '[middleware] X'],
            ['X', 'medium', 'custom', '[custom] X'],
        ], [], 'r');

        $this->assertSame(6, $decision->score);
    }

    #[Test]
    public function nothing_found_scores_nothing(): void
    {
        $decision = (new DecisionEngine)->decide([], [], 'r');

        $this->assertSame(0, $decision->score);
        $this->assertFalse($decision->exceedsThreshold());
        $this->assertSame([], $decision->ruleIds);
    }

    #[Test]
    public function rule_ids_are_gathered_once_and_in_order(): void
    {
        $decision = (new DecisionEngine)->decide(
            [['A', 'high', 'middleware', '[middleware] A'], ['B', 'low', 'custom', '[custom] B']],
            ['A' => [120001, 110001], 'B' => [110001, 8000042], 'Unrelated' => [1]],
            'r'
        );

        $this->assertSame([110001, 120001, 8000042], $decision->ruleIds);
    }

    #[Test]
    public function weights_and_threshold_come_from_config(): void
    {
        config(['threat-detection.scoring.weights' => ['high' => 10, 'medium' => 1, 'low' => 0], 'threat-detection.scoring.threshold' => 12]);

        $engine = new DecisionEngine;

        $this->assertSame(10, $engine->decide($this->findings('high'), [], 'r')->score);
        $this->assertFalse($engine->decide($this->findings('high'), [], 'r')->exceedsThreshold());
        $this->assertTrue($engine->decide($this->findings('high', 'medium', 'medium'), [], 'r')->exceedsThreshold());
        $this->assertSame(0, $engine->decide($this->findings('low'), [], 'r')->score);
    }

    #[Test]
    public function nonsense_configuration_falls_back_instead_of_disabling_scoring(): void
    {
        config(['threat-detection.scoring.weights' => ['high' => 'lots', 'medium' => -4, 'low' => null], 'threat-detection.scoring.threshold' => 0]);

        $engine = new DecisionEngine;

        $this->assertSame(['high' => 5, 'medium' => 3, 'low' => 2], $engine->weights());
        $this->assertSame(5, $engine->threshold(), 'a threshold of zero would make every request an attack');

        config(['threat-detection.scoring.threshold' => 'never']);
        $this->assertSame(5, $engine->threshold());
    }

    #[Test]
    public function an_unknown_severity_adds_nothing(): void
    {
        $this->assertSame(0, (new DecisionEngine)->decide([['X', 'critical', 'm', '[m] X']], [], 'r')->score);
    }

    // ── a User-Agent is the weakest evidence there is ─────────────────────

    /**
     * @param  array<int, array{0: string, 1: string}>  $agents  [label, level] of user-agent findings
     * @param  array<int, array{0: string, 1: string}>  $others  [label, level] of anything else
     */
    private function decide(array $agents, array $others = []): Decision
    {
        $findings = [];

        foreach ($agents as [$label, $level]) {
            $findings[] = [$label, $level, 'user-agent', "[user-agent] {$label}"];
        }

        foreach ($others as [$label, $level]) {
            $findings[] = [$label, $level, 'middleware', "[middleware] {$label}"];
        }

        return (new DecisionEngine)->decide($findings, [], 'r');
    }

    #[Test]
    public function scripted_and_headless_clients_are_scored_but_never_block_on_their_own(): void
    {
        // Two mediums would reach the threshold of 5 (3 + 3) if they were anything else.
        $decision = $this->decide([['Headless Chrome', 'medium'], ['Selenium WebDriver', 'medium']]);

        $this->assertSame(6, $decision->score, 'they are recorded and scored in full');
        $this->assertTrue($decision->exceedsThreshold());
        $this->assertSame(0, $decision->blockScore);
        $this->assertFalse($decision->shouldBlock());
    }

    #[Test]
    public function a_lot_of_low_user_agent_findings_never_block_either(): void
    {
        $this->assertFalse($this->decide([['cURL Command', 'low'], ['Python Script', 'low'], ['Go HTTP Client', 'low'], ['wget Command', 'low']])->shouldBlock());
    }

    #[Test]
    public function a_user_agent_finding_counts_once_something_else_corroborates_it(): void
    {
        // A medium payload finding (3) alone is below the threshold; a headless browser alongside it is not nothing.
        $alone = $this->decide([], [['Directory Traversal', 'medium']]);
        $with = $this->decide([['Headless Chrome', 'medium']], [['Directory Traversal', 'medium']]);

        $this->assertFalse($alone->shouldBlock());
        $this->assertTrue($with->shouldBlock());
        $this->assertSame(6, $with->blockScore);
    }

    #[Test]
    public function a_declared_attack_tool_is_a_high_finding_and_does_block_alone(): void
    {
        $this->assertTrue($this->decide([['SQLMap Scanner', 'high']])->shouldBlock());
    }

    #[Test]
    public function the_corroboration_must_itself_be_allowed_to_block(): void
    {
        // The paranoia gate removes the corroborating finding from the block score, so the weak one has nothing to lean on.
        $decision = (new DecisionEngine)->decide(
            [
                ['Headless Chrome', 'medium', 'user-agent', '[user-agent] Headless Chrome'],
                ['SQL SELECT Query', 'medium', 'middleware', '[middleware] SQL SELECT Query'],
            ],
            ['SQL SELECT Query' => [110005]],
            'r',
            fn (array $ids): int => 3,
            2
        );

        $this->assertFalse($decision->shouldBlock());
    }
    // ── a credential in the request is evidence of a leak, not of an attack ──

    /** @param  array<int, int>  $exposureIds */
    private function decideWithExposure(array $findings, array $ruleIdsByLabel, array $exposureIds): Decision
    {
        return (new DecisionEngine)->decide($findings, $ruleIdsByLabel, 'r', null, 4, static fn (array $ids): bool => array_diff($ids, $exposureIds) === []);
    }

    #[Test]
    public function a_credential_alone_is_scored_but_never_refused(): void
    {
        $decision = $this->decideWithExposure([['Password Exposure', 'high', 'custom', '[custom] Password Exposure']], ['Password Exposure' => [8811655]], [8811655]);

        $this->assertSame(5, $decision->score, 'the finding was not scored');
        $this->assertFalse($decision->shouldBlock(), 'a request was refused for containing a password');
    }

    #[Test]
    public function a_credential_alongside_an_attack_counts_towards_the_refusal(): void
    {
        $decision = $this->decideWithExposure([
            ['Password Exposure', 'high', 'custom', '[custom] Password Exposure'],
            ['Directory Traversal', 'medium', 'middleware', '[middleware] Directory Traversal'],
        ], ['Password Exposure' => [8811655], 'Directory Traversal' => [140001]], [8811655]);

        $this->assertTrue($decision->shouldBlock());
    }

    #[Test]
    public function an_attack_rule_that_shares_a_label_with_a_credential_rule_still_blocks(): void
    {
        // Only a finding whose every rule is a credential rule is weak.
        $decision = $this->decideWithExposure([['Mixed', 'high', 'custom', '[custom] Mixed']], ['Mixed' => [8811655, 110001]], [8811655]);

        $this->assertTrue($decision->shouldBlock());
    }
}
