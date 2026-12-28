<?php

namespace Dhanush167\ThreatDetection\Detection;

use Dhanush167\ThreatDetection\Services\PatternValidators;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Runs the patterns over a request and reports what matched.
 *
 * Each segment is cut into scan windows, normalised, pre-screened for the
 * categories whose keywords it contains, and matched against the built-in and
 * custom patterns. A match is [label, level, source, context] plus the payload's
 * fingerprint and variant, which the actor signals use.
 *
 * A pattern that cannot be evaluated (PCRE gave up) is not "no match": that
 * would turn the resource limit that stops a denial of service into a bypass.
 * The request is reported as a Pattern Evaluation Failure instead.
 */
class PatternMatcher
{
    use LogsQuietly;

    /**
     * Labels that are not reported on login and registration paths, where a
     * password, token or identifier in the request is the point of the request.
     *
     * @var array<int, string>
     */
    private const AUTH_PATH_EXEMPT = [
        'Password Exposure',
        'Mobile Number Detected',
        'Aadhaar Number Detected',
        'PAN Number Detected',
        'Bank Account Number Detected',
        'IFSC Code Detected',
        'Session ID Leak',
        'Bearer Token Detected',
        'Access Token Leak',
        'API Key Exposure',
    ];

    /**
     * Contexts that carry ambient, mostly-opaque values rather than input the
     * visitor typed: cookies and the Referer. Only attacks are looked for there.
     *
     * Credential and personal-data detectors ("Session ID Leak", "JWT Token
     * Found") would fire on every session cookie, and the encoding-evasion
     * patterns on every percent-encoded search URL in a Referer. Neither means
     * anything in these places.
     *
     * @var array<int, string>
     */
    private const AMBIENT_CONTEXTS = ['cookies', 'referer'];

    /**
     * The pattern categories that describe an attack on the application, as
     * opposed to a leak, a probe or a personal-data shape.
     *
     * @var array<int, string>
     */
    private const ATTACK_CATEGORIES = ['sql', 'sqlbool', 'xss', 'rce', 'path', 'ssrf', 'cmd', 'injection', 'ssti', 'deser', 'cve'];

    /** Reported when a segment is larger than the scan budget, so the rest went unread. */
    public function __construct(
        private PatternCatalogue $catalogue,
        private Normalizer $normalizer,
    ) {}

    public const OVERSIZED_LABEL = 'Oversized Request Segment';

    /** Reported in place of silence when a detection pattern cannot be evaluated. */
    public const PATTERN_FAILURE_LABEL = 'Pattern Evaluation Failure';

    /** @var array<string, true> Labels whose pattern failed during the current scan */
    private array $patternFailures = [];

    /**
     * The label => validator map, read once at the start of a scan.
     *
     * It used to be read from config for every pattern evaluated: a dozen
     * segments' worth of dot-notation lookups, a hundred and fifty patterns
     * each, on every request. Held for one scan only, never longer, so a config
     * change between requests (a test, an Octane reload) still takes effect.
     *
     * @var array<string, string>
     */
    private array $validators = [];

    /** @var array<string, bool> Unknown validator names already warned about */
    private static array $validatorWarned = [];

    /** @var array<string, true> Labels already warned about in this process */
    private static array $patternFailureWarned = [];

    /**
     * @param  array<string, string>  $segments
     * @return array<int, array{label: string, threat_level: string, source: string, context: string, fingerprint?: string, variant?: string}>
     */
    public function scan(
        array $segments,
        string $source = 'default',
        bool $isAuthPath = false
    ): array {
        $matches = [];
        $this->patternFailures = [];
        $this->validators = $this->loadValidators();
        $mode = config('threat-detection.detection_mode', 'balanced');
        $maxDetections = (int) config('threat-detection.max_detections_per_request', 0);

        // Evasion labels already recorded this request. The 'raw' segment is the
        // same data in a different encoding, not an independent occurrence, so
        // it must not double-count a label the decoded segments already found.
        $seenEvasionLabels = [];

        /*
         * Every segment is scanned in bounded windows rather than cut at its
         * first 8,000 bytes.
         *
         * The cut kept each regex's input small, but it also meant a request
         * could hide a payload by putting 8 KB of filler in front of it: the
         * attack sat past the cut, was never matched, and nothing was logged.
         * Confirmed against this package with a 9,000-byte first field ahead
         * of a UNION SELECT, an XSS tag and a JSON body.
         *
         * Windows overlap so a payload straddling a boundary is still whole in
         * one of them, and each window is as small as the old cap was, so no
         * single regex sees more input than before. The number of windows is
         * bounded, which bounds the total work; a segment bigger than that is
         * reported as oversized rather than passed without comment.
         *
         * 'raw' stays last, as detectThreatPatternsWithContext() requires.
         */
        $units = [];
        $windowed = false;
        $oversizedContext = null;

        foreach ($segments as $context => $segmentPayload) {
            if (empty($segmentPayload)) {
                continue;
            }

            [$windows, $truncated] = ScanWindows::split($segmentPayload);

            if (count($windows) > 1) {
                $windowed = true;
            }

            if ($truncated) {
                $oversizedContext ??= $context;
            }

            foreach ($windows as $window) {
                $units[] = [$context, $window];
            }
        }

        foreach ($units as [$context, $segmentPayload]) {
            // The still-encoded request. Only the evasion patterns run here —
            // every other pattern would duplicate the decoded segments.
            if ($context === 'raw') {
                foreach ($this->catalogue->getEvasionPatterns() as $regex => $label) {
                    if ($this->capIsUnbeatable($matches, $maxDetections)) {
                        break 2;
                    }
                    if (isset($seenEvasionLabels[$label])) {
                        continue;
                    }
                    if ($this->patternMatches($regex, $segmentPayload, $label)) {
                        $seenEvasionLabels[$label] = true;
                        $matches[] = [
                            'label' => $label,
                            'threat_level' => 'high',
                            'source' => $source,
                            'context' => $context,
                            'rule_id' => $this->catalogue->evasionRuleId($label),
                        ];
                    }
                }

                continue;
            }

            // Keyword pre-screen. It gates the keyword-mapped patterns only:
            // format-shaped patterns (PII, custom rules with no category) must
            // still run, since a bare Aadhaar or card number contains no attack
            // keyword by definition. With no such pattern in play the segment
            // can be skipped outright, as before.
            //
            // The path is exempt: the pre-screen exists to keep large bodies off
            // the regex engine, and a URL is a few dozen bytes. Screening it
            // discarded the highest-signal segment there is — "/.env" and
            // "/admin" contain no keyword from the list, which is precisely why
            // they are worth matching.
            //
            // And a rule's own keyword is reason enough on its own. The character
            // screen alone dropped text that carries no quote, bracket or angle
            // bracket but is exactly what a rule looks for: "allow_url_include=1",
            // "api_key=...", "nc -lvp 4444", "GROUP BY id HAVING 1=1". Those rules
            // could not fire in the default mode at all; the attack corpus found them.
            // Except the file-name keywords ("composer.json", ".env"): a question
            // that names a file is ordinary text, and a traversal that reads one
            // carries "../" or a path, which the checks above already see.
            $prescreened = $context === 'path'
                || $this->catalogue->hasSuspiciousCharacters($segmentPayload)
                || array_diff_key($this->catalogue->getRelevantCategories($segmentPayload), ['path' => true]) !== [];

            if (!$prescreened && !$this->catalogue->hasAlwaysRunPatterns()) {
                continue;
            }

            // Evasion patterns run on the un-normalized payload
            if ($prescreened && !in_array($context, self::AMBIENT_CONTEXTS, true)) {
                foreach ($this->catalogue->getEvasionPatterns() as $regex => $label) {
                    if ($this->capIsUnbeatable($matches, $maxDetections)) {
                        break 2;
                    }
                    if ($this->patternMatches($regex, $segmentPayload, $label)) {
                        $seenEvasionLabels[$label] = true;
                        $matches[] = [
                            'label' => $label,
                            'threat_level' => 'high',
                            'source' => $source,
                            'context' => $context,
                            'rule_id' => $this->catalogue->evasionRuleId($label),
                        ];
                    }
                }
            }

            $normalizedPayload = $this->normalizer->normalize($segmentPayload);

            // What the payload says once SQL line comments are read as
            // MySQL reads them. Null (the usual case) when there are none.
            $commentless = $this->normalizer->withoutLineComments($normalizedPayload);

            /*
             * The semantic identity of this segment: what the payload *means*
             * once decoded, not what it looked like on the wire.
             *
             * Computed once per segment and carried on every match from it, so
             * ActorSignalRecorder can count distinct meanings per actor without
             * re-normalising or storing the text. Callers that do not know the
             * key simply ignore it.
             *
             * Only the normalised stage gets one. An evasion match describes
             * the encoding rather than the payload, and the whole point of the
             * fingerprint is that encoding is the part that varies.
             */
            $fingerprint = $this->fingerprintOf($normalizedPayload);

            /*
             * And the surface form, which is the half that varies.
             *
             * A mutation chain is many *different* raw payloads that mean the
             * *same* thing, so counting distinct fingerprints would count it
             * as one: normalisation is what collapses them. The signal is the
             * number of distinct variants sharing one fingerprint.
             */
            $variant = $this->variantOf($segmentPayload);

            // Category-based lazy loading: only run regex for categories whose
            // keywords appear in the payload. Skips ~80% of patterns on average.
            $relevantCategories = $prescreened ? $this->catalogue->getRelevantCategories($normalizedPayload) : [];

            foreach ($this->catalogue->rules()->active() as $rule) {
                if ($this->capIsUnbeatable($matches, $maxDetections)) {
                    break 2;
                }

                $label = $rule->name;
                $level = $rule->severity;

                // Rules that did not ship with the package: the credentials they
                // look for are the point of a login request.
                if (!$rule->isBuiltin() && $isAuthPath && in_array($label, self::AUTH_PATH_EXEMPT)) {
                    continue;
                }

                if ($rule->contexts !== null && !in_array($context, $rule->contexts, true)) {
                    continue;
                }

                if ($mode === 'relaxed' && $level !== 'high') {
                    continue;
                }

                // Skip patterns whose category keywords aren't in the payload. A
                // rule with no category is format-shaped and always runs.
                if ($rule->category !== null && !isset($relevantCategories[$rule->category])) {
                    continue;
                }

                // A rule that names its contexts is taken at its word; one that
                // does not is held to the ambient-context rule.
                if ($rule->contexts === null && !$this->contextAllows($context, $label, $level)) {
                    continue;
                }

                if ($context === 'params' && $this->alreadyFound($matches, $label)) {
                    continue;
                }

                if ($this->patternMatches($rule->pattern, $normalizedPayload, $label, $rule->validator) || ($commentless !== null && $this->patternMatches($rule->pattern, $commentless, $label, $rule->validator))) {
                    $matches[] = [
                        'label' => $label,
                        'threat_level' => $level,
                        'source' => $rule->isBuiltin() ? $source : 'custom',
                        'context' => $context,
                        'rule_id' => $rule->id,
                        'fingerprint' => $fingerprint,
                        'variant' => $variant,
                    ];
                }
            }
        }

        // The same label found in two overlapping windows of one segment is one
        // finding, not two: counting it twice would inflate the confidence score
        // of exactly the large requests the windows exist for.
        if ($windowed) {
            $unique = [];

            foreach ($matches as $match) {
                $unique[$match['label'] . '|' . $match['context'] . '|' . $match['source']] ??= $match;
            }

            $matches = array_values($unique);
        }

        $reported = $this->applySeverityCap($matches, $maxDetections);

        // After the cap, not before it: padding a request with cheap matches
        // must not be a way to push these out of the report.
        if ($oversizedContext !== null
            && $mode !== 'relaxed'
            && config('threat-detection.scan.flag_oversized', true)
        ) {
            $level = config('threat-detection.scan.oversized_level', 'medium');

            $reported[] = [
                'label' => self::OVERSIZED_LABEL,
                'threat_level' => in_array($level, ['low', 'medium', 'high'], true) ? $level : 'low',
                'source' => $source,
                'context' => $oversizedContext,
            ];
        }

        if ($this->patternFailures !== []) {
            $reported[] = [
                'label' => self::PATTERN_FAILURE_LABEL,
                'threat_level' => 'medium',
                'source' => 'engine',
                'context' => 'engine',
            ];
        }

        return $reported;
    }

    /**
     * Whether a pattern is meant to run in this context. Everywhere but the
     * ambient contexts the answer is yes; there, only attack patterns of medium
     * or high severity run.
     *
     * The severity floor is what keeps a search engine's Referer quiet. The
     * low-severity SQL patterns match ordinary English ("select the best
     * option from the list"), and a Referer carries whatever the visitor typed
     * into somebody else's search box.
     */
    private function contextAllows(string $context, string $label, string $level): bool
    {
        if (!in_array($context, self::AMBIENT_CONTEXTS, true)) {
            return true;
        }

        if ($level === 'low') {
            return false;
        }

        $category = $this->catalogue->labelCategories()[$label] ?? null;

        return $category !== null && in_array($category, self::ATTACK_CATEGORIES, true);
    }

    /**
     * Whether a label has already been reported from another segment.
     *
     * Used for parameter names, which are the same data as the query segment
     * seen before PHP rewrote them. Reporting a label that segment already
     * found would count one attack twice toward the confidence score.
     *
     * @param  array<int, array{label: string}>  $matches
     */
    private function alreadyFound(array $matches, string $label): bool
    {
        foreach ($matches as $match) {
            if ($match['label'] === $label) {
                return true;
            }
        }

        return false;
    }

    /**
     * Report the most severe matches, not the first ones found.
     *
     * max_detections_per_request stopped the scan as soon as the cap was full,
     * and patterns are evaluated in list order — so an attacker who padded a
     * request with cheap matches that sit earlier in that order consumed the
     * budget before the real payload was reached. With the cap at 3, a request
     * carrying three XSS matches and a SQL injection recorded the three XSS
     * matches and not the injection.
     *
     * Raising the cap would not fix it; ordering does. The cap now bounds what
     * is *reported*, and what survives is chosen by severity rather than by
     * position in the pattern list.
     *
     * usort is stable on PHP 8, so matches of equal severity keep the order
     * they were found in and the output stays deterministic.
     *
     * @param  array<int, array{label: string, threat_level: string, source: string, context: string}>  $matches
     * @return array<int, array{label: string, threat_level: string, source: string, context: string}>
     */
    private function applySeverityCap(array $matches, int $maxDetections): array
    {
        if ($maxDetections <= 0 || count($matches) <= $maxDetections) {
            return $matches;
        }

        $rank = ['high' => 3, 'medium' => 2, 'low' => 1];

        usort(
            $matches,
            static fn ($a, $b) => ($rank[$b['threat_level']] ?? 0) <=> ($rank[$a['threat_level']] ?? 0)
        );

        return array_slice($matches, 0, $maxDetections);
    }

    /**
     * Whether scanning further could still change what gets reported.
     *
     * Once the cap is filled with high-severity matches nothing found later can
     * outrank them, so the scan can stop — which keeps the early exit for the
     * clearly-malicious request the config comment describes, without letting a
     * padded one decide what is kept.
     *
     * @param  array<int, array{threat_level: string}>  $matches
     */
    private function capIsUnbeatable(array $matches, int $maxDetections): bool
    {
        if ($maxDetections <= 0) {
            return false;
        }

        $high = 0;

        foreach ($matches as $match) {
            if ($match['threat_level'] === 'high' && ++$high >= $maxDetections) {
                return true;
            }
        }

        return false;
    }

    /**
     * Match, no match — or the engine gave up, which is neither.
     *
     * PHP stops catastrophic backtracking with pcre.backtrack_limit and
     * pcre.jit's stack limit, and preg_match() then returns false. Reading
     * that as "no match" — as this did until now — turns the resource limit
     * that exists to stop a denial of service into a silent bypass: craft an
     * input that makes one pattern blow up, and that pattern stops existing
     * for your request. It is the oldest lesson in regex-based detection:
     * backtracking in Snort's rule matching made inspection up to 1.5 million
     * times slower, and 4.0 kbps perpetually disabled an unmodified NIDS
     * (Smith, Estan and Jha, ACSAC 2006). The SoK on ReDoS (arXiv:2406.11618)
     * lists these limits as PHP's defence — which is exactly why a PHP
     * detector has to notice when they fire.
     *
     * An earlier audit rewrote one pattern that failed this way. This handles
     * the failure mode itself: any pattern, shipped or an operator's own,
     * present or future. The request is reported rather than passed, and the
     * pattern is named in the log so it can be fixed.
     *
     * Impure: a failure is recorded on the instance for the current scan.
     *
     * @phpstan-impure
     */
    private function evaluate(string $regex, string $payload, string $label): bool
    {
        $result = @preg_match($regex, $payload);

        if ($result === false) {
            $this->notePatternFailure($label, preg_last_error_msg());

            return false;
        }

        return $result === 1;
    }

    private function notePatternFailure(string $label, string $error): void
    {
        $this->patternFailures[$label] = true;

        if (isset(self::$patternFailureWarned[$label])) {
            return;
        }
        self::$patternFailureWarned[$label] = true;

        self::logOnce('pattern-failure:' . $label, 'warning',
            "Threat detection: the pattern for '{$label}' could not be evaluated ({$error}). "
            . "The request was reported as '" . self::PATTERN_FAILURE_LABEL . "' rather than passed. "
            . 'A pattern that fails on real traffic backtracks badly and should be rewritten.'
        );
    }

    /**
     * Post-match validation. A pattern label mapped to a named validator in
     * config('threat-detection.pattern_validators') only counts as a match
     * when at least one matched value passes that validator — e.g. a 12-digit
     * run is only an Aadhaar number if its Verhoeff checksum holds. Labels
     * without a validator keep the plain boolean regex check, so this costs
     * nothing on the hot path unless explicitly configured.
     *
     * An array-form custom pattern can name its validator inline; that takes
     * precedence over the pattern_validators label map.
     *
     * Impure: an evaluation failure is recorded for the current scan.
     *
     * @phpstan-impure
     */
    private function patternMatches(string $regex, string $payload, string $label, ?string $inlineValidator = null): bool
    {
        $validator = $inlineValidator ?? $this->validators[$label] ?? null;

        if ($validator === null) {
            return $this->evaluate($regex, $payload, $label);
        }

        if (!PatternValidators::known($validator)) {
            // Fail open on a typo — a misconfigured validator must never
            // silently disable a detection pattern.
            if (!isset(self::$validatorWarned[$validator])) {
                self::logOnce('validator:' . $validator, 'warning', "Threat detection: unknown pattern validator '{$validator}' for '{$label}'; matches are counted unvalidated.");
                self::$validatorWarned[$validator] = true;
            }

            return $this->evaluate($regex, $payload, $label);
        }

        $count = @preg_match_all($regex, $payload, $found);

        if ($count === false) {
            $this->notePatternFailure($label, preg_last_error_msg());

            return false;
        }

        if ($count === 0) {
            return false;
        }

        foreach ($found[0] as $value) {
            if (PatternValidators::passes($validator, $value)) {
                return true;
            }
        }

        return false;
    }

    /**
     * What the payload *means*: a short identity for its normalised form.
     *
     * Two requests share this when they decode to the same thing, however they
     * were encoded — the property the mutation-chain signal is built on.
     *
     * Case is folded here, and nowhere else. normalizeForDetection() does not
     * lowercase — it has no reason to, because every pattern is matched
     * case-insensitively — but "UNION SELECT" and "Union Select" are the same
     * attack, and changing case is about the cheapest bypass mutation there
     * is. Without folding, an actor alternating case split into several
     * fingerprints and the chain that should have been one read as two. An
     * end-to-end run caught that; the per-feature tests never used mixed case.
     *
     * Whitespace is *not* re-collapsed: normalizeForDetection() already
     * collapses and trims as its final step, so doing it again was dead code.
     *
     * Truncated SHA-256 rather than the text, for two reasons. Normalisation
     * runs before redaction, so the text can contain credentials; and 16 hex
     * characters is 64 bits, ample for grouping attempts inside an hour and
     * narrow enough to index on every supported database.
     */
    private function fingerprintOf(string $normalizedPayload): string
    {
        return substr(hash('sha256', mb_strtolower($normalizedPayload)), 0, 16);
    }

    /**
     * What the payload *looked like*: a short identity for the bytes as they
     * arrived, before any decoding.
     *
     * Deliberately not canonicalised. Re-spacing a payload to slip a signature
     * is a surface mutation like any other, and collapsing whitespace here
     * would hide exactly the variation this column exists to count. That is
     * the whole split: the fingerprint is meant to collapse, the variant is
     * meant not to.
     */
    private function variantOf(string $rawPayload): string
    {
        return substr(hash('sha256', $rawPayload), 0, 16);
    }

    /**
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    public function scanPayload(string $payload, string $source = 'default', bool $isAuthPath = false): array
    {
        $matches = [];
        $this->patternFailures = [];
        $this->validators = $this->loadValidators();

        foreach ($this->catalogue->rules()->active() as $rule) {
            // Context restrictions don't apply here — this method scans a single
            // opaque payload, so there is no segment to restrict by.
            if (!$this->patternMatches($rule->pattern, $payload, $rule->name, $rule->validator)) {
                continue;
            }

            if ($rule->isBuiltin()) {
                $matches[] = [$rule->name, $rule->severity, $source];

                continue;
            }

            if ($isAuthPath && in_array($rule->name, self::AUTH_PATH_EXEMPT)) {
                continue;
            }

            $matches[] = [$rule->name, $rule->severity, 'custom'];
        }

        if ($this->patternFailures !== []) {
            $matches[] = [self::PATTERN_FAILURE_LABEL, 'medium', 'engine'];
        }

        return $matches;
    }

    /** @return array<string, string> */
    private function loadValidators(): array
    {
        $configured = config('threat-detection.pattern_validators', []);

        return is_array($configured) ? $configured : [];
    }

    /** Forget which warnings were already given, so they can be given again. */
    public static function flushCaches(): void
    {
        self::$validatorWarned = [];
        self::$patternFailureWarned = [];
        self::flushLoggedOnce();
    }
}
