<?php

namespace Dhanush167\ThreatDetection\Services;

use Dhanush167\ThreatDetection\Detection\DdosMonitor;
use Dhanush167\ThreatDetection\Detection\Normalizer;
use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Detection\PatternMatcher;
use Dhanush167\ThreatDetection\Detection\PayloadBuilder;
use Dhanush167\ThreatDetection\Detection\Redactor;
use Dhanush167\ThreatDetection\Detection\SsrfInspector;
use Dhanush167\ThreatDetection\Detection\ThreatRecorder;
use Dhanush167\ThreatDetection\Detection\UploadInspector;
use Dhanush167\ThreatDetection\Detection\UserAgentClassifier;
use Dhanush167\ThreatDetection\Events\DdosThresholdExceeded;
use Dhanush167\ThreatDetection\Events\ThreatDetected;
use Dhanush167\ThreatDetection\Firewall\BanStore;
use Dhanush167\ThreatDetection\Firewall\EnforcementState;
use Dhanush167\ThreatDetection\Firewall\Escalator;
use Dhanush167\ThreatDetection\Rules\Decision;
use Dhanush167\ThreatDetection\Rules\DecisionEngine;
use Dhanush167\ThreatDetection\Rules\Findings;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Dhanush167\ThreatDetection\Support\UserKey;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\IpUtils;

class ThreatDetectionService
{
    use LogsQuietly;

    protected DdosMonitor $ddos;

    protected ConfidenceScorer $confidenceScorer;

    protected ExclusionRuleService $exclusionRuleService;

    protected ThreatCorrelationService $correlation;

    protected ActorSignalRecorder $actorSignals;

    protected UserAgentClassifier $userAgents;

    protected PatternCatalogue $catalogue;

    protected PayloadBuilder $payloads;

    protected Normalizer $normalizer;

    protected Redactor $redactor;

    protected PatternMatcher $matcher;

    protected ThreatRecorder $recorder;

    protected ClientIpResolver $clientIps;

    protected UploadInspector $uploads;

    protected SsrfInspector $ssrf;

    protected DecisionEngine $decisions;

    public function __construct(
        ?ConfidenceScorer $confidenceScorer = null,
        ?ExclusionRuleService $exclusionRuleService = null,
        ?ThreatCorrelationService $correlation = null,
        ?ActorSignalRecorder $actorSignals = null,
        ?ClientIpResolver $clientIps = null
    ) {
        $this->clientIps = $clientIps ?? new ClientIpResolver;
        $this->uploads = new UploadInspector;
        $this->ssrf = new SsrfInspector;
        $this->decisions = new DecisionEngine;
        $this->ddos = new DdosMonitor;
        $this->confidenceScorer = $confidenceScorer ?? new ConfidenceScorer;
        $this->exclusionRuleService = $exclusionRuleService ?? new ExclusionRuleService;
        $this->correlation = $correlation ?? new ThreatCorrelationService;
        $this->actorSignals = $actorSignals ?? new ActorSignalRecorder;
        $this->userAgents = new UserAgentClassifier;
        $this->catalogue = new PatternCatalogue;
        $this->payloads = new PayloadBuilder;
        $this->normalizer = new Normalizer;
        $this->redactor = new Redactor($this->catalogue);
        $this->matcher = new PatternMatcher($this->catalogue, $this->normalizer);
        $this->recorder = new ThreatRecorder($this->redactor);
    }

    /**
     * Whether the IP is on the operator whitelist (exact or CIDR).
     * Whitelisted clients are exempt from detection and from isBlocklisted().
     */
    public function isWhitelisted(string $ip): bool
    {
        return $this->ipMatches($ip, config('threat-detection.whitelisted_ips', []));
    }

    /**
     * Whether the IP is skipped by the firewall altogether (firewall.bypass_ips):
     * not inspected, not counted, never refused, even where a whitelisted address
     * would still be inspected.
     */
    public function isBypassed(string $ip): bool
    {
        return $this->ipMatches($ip, config('threat-detection.firewall.bypass_ips', []));
    }

    /**
     * Whether the IP is on the static operator denylist (exact or CIDR).
     *
     * This only answers the question. FirewallMiddleware refuses these
     * addresses in `enforce` mode; the passive middleware never does, and an
     * application can act on the answer in its own middleware (see "Acting on
     * the data" in docs/operations.md). The whitelist wins on overlap.
     */
    public function isBlocklisted(string $ip): bool
    {
        if ($this->isWhitelisted($ip)) {
            return false;
        }

        return $this->ipMatches($ip, config('threat-detection.blocklisted_ips', []));
    }

    /**
     * Whether the IP matches any entry (exact or CIDR) in the given list.
     *
     * Entries are trimmed before matching: IpUtils::checkIp() treats an entry
     * with stray whitespace (" 1.2.3.4") as unparsable and silently never
     * matches it. The shipped config trims on parse, but an application
     * running a stale published copy of it would pass untrimmed entries here —
     * and a whitelist that silently stopped matching must not take effect.
     */
    private function ipMatches(string $ip, mixed $list): bool
    {
        $entries = array_filter(array_map(
            static fn ($entry): string => is_string($entry) ? trim($entry) : '',
            (array) $list
        ), static fn (string $entry): bool => $entry !== '');

        return $ip !== '' && $entries !== [] && IpUtils::checkIp($ip, array_values($entries));
    }

    public function detectAndLogFromRequest(Request $request): void
    {
        // Set only by the HTTP middleware. A direct call (a command, a test, your
        // own code) writes before it returns, as it always did.
        $defer = (bool) $request->attributes->get('threat-detection:defer', false);

        $ip = $this->clientIp($request);
        $url = $this->redactor->storable($this->requestUrl($request));
        // Route path only (never the query string) so api_route_filtering
        // cannot be toggled on/off by an attacker appending ?x=/api/ to the URL.
        $isApiRoute = str_contains('/' . trim($request->path(), '/') . '/', '/api/');
        $userAgent = $this->redactor->storable($request->userAgent() ?? 'N/A');
        $isAuthPath = $request->attributes->get('threat-detection:auth-path', false);
        $isContentPath = $request->attributes->get('threat-detection:content-path', false);
        $mode = config('threat-detection.detection_mode', 'balanced');

        $botThreats = $this->userAgents->classify($userAgent);
        $isAttackTool = $this->confidenceScorer->isAttackToolUserAgent($userAgent);

        if ($this->ddos->record($ip)) {
            $this->logDdosThreat($request, $ip, $url, $userAgent);
        }

        // Probe detection: check for known vulnerable path probes
        $probeThreats = [];
        $probeResult = $request->attributes->get('threat-detection:probe');
        if ($probeResult) {
            $probeThreats[] = [$probeResult['label'], $probeResult['level'], 'probe'];
        }

        // Build segments once, reuse for both detection and payload logging
        $requestPayload = $this->payloads->build($request);
        $segments = $requestPayload->segments;
        $contextMatches = $this->detectThreatPatternsWithContext($segments, 'middleware', $isAuthPath);

        $patternThreats = [];
        $contextWeights = [];
        foreach ($contextMatches as $match) {
            $patternThreats[] = [$match['label'], $match['threat_level'], $match['source']];
            $weight = config('threat-detection.context_weights.' . $match['context'], 1.0);
            // Keep the most suspicious context a label was seen in. Plain
            // assignment let a later low-weight segment (body, 1.0) erase the
            // score bonus earned by an earlier high-weight one (query, 1.5).
            $contextWeights[$match['label']] = max($contextWeights[$match['label']] ?? 0, $weight);
        }

        // What the patterns cannot see: the files in the request, a URL that
        // names an internal address in a form no pattern lists, a body the
        // builder could only read the ends of, and a Host nobody expected.
        $upload = $this->uploads->inspect($request);
        $extraThreats = array_merge(
            $upload['findings'],
            $this->obfuscatedSsrf($requestPayload->data, $patternThreats),
            $this->truncationThreats($requestPayload->truncated, $patternThreats, $mode),
            $this->unexpectedHost($request)
        );

        $allThreats = array_merge($probeThreats, $botThreats, $patternThreats, $extraThreats);

        // A request that matched nothing is done: no decision, no id, no work.
        // (Scoring and request ids are for requests that found something, and
        // this is the overwhelming majority of traffic.)
        if ($allThreats === []) {
            return;
        }

        // The cookies and the Referer are stored only when something matched
        // in them; the files only when one of them is the finding.
        $storeAlso = array_values(array_intersect(array_unique(array_column($contextMatches, 'context')), ['cookies', 'referer']));
        $payload = $this->redactor->storablePayload($segments, $requestPayload->data, $storeAlso);

        if ($upload['files'] !== []) {
            $payload = 'FILES: ' . json_encode($upload['files'], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES) . ($payload !== '' ? "\n" . $payload : '');
        }

        // Which rules (and findings that are not rules) stand behind each label.
        // Stored with the row, so a detection can be traced to the rule that
        // made it and excluded by that rule alone.
        $ruleIdsByLabel = $this->ruleIdsByLabel($contextMatches, $allThreats);
        $requestId = (string) ($request->attributes->get('threat-detection:request-id') ?? Str::ulid());
        $request->attributes->set('threat-detection:request-id', $requestId);

        $confidence = $this->confidenceScorer->calculate(
            $allThreats,
            $contextWeights,
            $isAttackTool,
            $mode
        );

        /*
         * Recorded here, above the confidence floor and above the five-minute
         * dedup, because both of those gates exist to keep threat_logs small
         * and both destroy the evidence of an actor iterating on a payload.
         *
         * A request that matched nothing reaches this with an empty array and
         * writes nothing, so clean traffic is untouched. Off by default.
         */
        $this->actorSignals->record((string) $ip, $contextMatches);

        /*
         * The floor a detection must clear to be kept, per mode.
         *
         * Relaxed is 25 because that is the lowest score a lone high-severity
         * match can produce. Only high-severity patterns run in that mode and
         * ConfidenceScorer subtracts 10 from every score, so one match scores
         *
         *     20 base + 15 high-severity + 10 context - 10 relaxed = 35
         *
         * from the path, query or headers, and 25 from a request body, where
         * the context weight is 1.0 and earns no bonus. A higher floor would
         * discard every attack that tripped exactly one pattern unless the
         * client also carried an attack-tool user agent (+25) — a
         * two-signature minimum instead of "only high-severity patterns".
         * Relaxed is still much stricter than balanced: its severity filter,
         * not its confidence floor, does the work.
         */
        $modeMinConfidence = match ($mode) {
            'strict' => 0,
            'relaxed' => 25,
            default => 10,
        };

        // Apply the higher of: mode-based threshold OR config-based threshold
        $configMinConfidence = (int) config('threat-detection.min_confidence', 0);
        $minConfidence = max($modeMinConfidence, $configMinConfidence);

        // What survives the operator's own suppression: the API route filter,
        // content paths and exclusion rules. These are what the decision is made
        // on, so a finding the operator has said to ignore does not count
        // against the request.
        //
        // Deliberately *before* the logging floor and before deduplication.
        // Both exist to keep the table small, and both would otherwise make a
        // repeated attack look smaller each time it came back.
        $eligible = [];
        $routeName = null;
        $routeResolved = false;

        foreach ($allThreats as [$label, $level, $sourceTag]) {
            if (
                config('threat-detection.api_route_filtering.enabled', true)
                && $isApiRoute
                && in_array($level, config('threat-detection.api_route_filtering.suppress_levels', ['low', 'medium']))
                && !$this->isNeverSuppressed($label)
            ) {
                continue;
            }

            if ($isContentPath && $level !== 'high') {
                continue;
            }

            $type = "[$sourceTag] $label";

            if ($this->exclusionRuleService->isExcluded($type, $url, $ruleIdsByLabel[$label] ?? [], function () use ($request, &$routeName, &$routeResolved): ?string {
                // Matching the route is only ever needed when an exclusion names
                // one, and finding it means matching the request to the routes.
                if (!$routeResolved) {
                    $routeResolved = true;
                    $routeName = $this->routeNameOf($request);
                }

                return $routeName;
            })) {
                continue;
            }

            $eligible[] = [$label, $level, $sourceTag, $type];
        }

        $decision = $this->judge($eligible, $ruleIdsByLabel, $requestId);

        // Set for every request that matched anything, even when everything was
        // then ignored (a decision with a score of zero). A request that matched
        // nothing returned above and has none: its absence is how a caller tells
        // a clean request from one that was found and excused.
        $request->attributes->set('threat-detection:decision', $decision);

        // What the firewall is doing with this request, if it is the firewall that
        // is asking. Rows say so: 'blocked' when it was refused, 'would_block'
        // when it only would have been (monitor mode). Anything that is not the
        // firewall (the passive middleware, a direct call) leaves it 'logged'.
        $firewallMode = $request->attributes->get('threat-detection:mode');
        $refused = in_array($firewallMode, ['monitor', 'enforce'], true) && $decision->shouldBlock();
        $action = !$refused ? 'logged' : ($firewallMode === 'enforce' ? 'blocked' : 'would_block');

        // A request that was refused is always written down, past the logging
        // floor and past deduplication. The page it was shown carries a reference
        // number, and that number must lead to a row: a repeat within five minutes
        // used to be dropped here, which for a blocked client would leave their
        // reference pointing at nothing. The ban that follows repeated refusals is
        // what stops this from being a row per request.
        $mustLog = $firewallMode === 'enforce' && $refused;

        // One that would have been refused is past the floor too, or monitor mode
        // would hide the very requests it is there to show.
        if ($confidence['score'] < $minConfidence && !$refused) {
            return;
        }

        // Collect all log entries for batch insert
        $batchLogData = [];
        $logLines = [];
        $notificationQueue = [];
        $seenTypes = [];   // within-request dedup; cache mark deferred until after a successful write

        // Detection is finished; from here on we are deciding what to *keep*.
        //
        // Two independent passes, because they answer different questions.
        //
        // redact() masks the values matched by sensitive patterns that fired,
        // so the log does not become a second cleartext copy of the data it
        // just warned about.
        //
        // redactSensitiveFields() masks anything sitting under a credential
        // field name, whether or not a pattern noticed it. That distinction is
        // the whole point: the credential patterns are written for the wire
        // form (password=…), and every segment is json_encoded before matching
        // ("password":"…"), so the closing quote before the separator meant
        // they never fired on an ordinary login form — and redaction keyed on
        // them therefore never ran. Every password posted to a login route
        // during an attack was stored in cleartext for the whole retention
        // period.
        //
        // The URL matters as much as the body: a credential or a PAN in a
        // query string lands in the url column otherwise.
        $sensitive = $this->redactor->sensitiveLabelsAmong($allThreats);
        $truncatedPayload = $this->redactor->redactSensitiveFields(
            $this->redactor->redact(substr($payload, 0, 2000), $sensitive)
        );
        $storedUrl = $this->redactor->bounded($this->redactor->redactUrl($url, $sensitive));
        $storedUserAgent = $this->redactor->bounded($userAgent);

        $now = now();
        $userId = $this->signedInUserId($request);

        foreach ($eligible as [$label, $level, $sourceTag, $type]) {
            // Skip if logged in a recent request (cross-request dedup) or already
            // queued for this request (within-request dedup). The 5-minute cache
            // mark is applied only after a successful write (see below), so a
            // failed insert does not silently mute this threat.
            if (($this->recorder->isRecentlyLogged($ip, $type) && !$mustLog) || isset($seenTypes[$type])) {
                continue;
            }
            $seenTypes[$type] = true;

            $logData = [
                'ip_address' => $ip,
                'url' => $storedUrl,
                'user_agent' => $storedUserAgent,
                'type' => $type,
                'payload' => $truncatedPayload,
                'threat_level' => $level,
                'confidence_score' => $confidence['score'],
                'confidence_label' => $confidence['label'],
                'action_taken' => $action,
                'rule_ids' => $this->joinRuleIds($ruleIdsByLabel[$label] ?? []),
                'anomaly_score' => min(65535, $decision->score),
                'request_id' => $requestId,
                'user_id' => $userId,
                'created_at' => $now,
                'updated_at' => $now,
            ];

            $batchLogData[] = $logData;

            // Collect notification data
            if (
                config('threat-detection.notifications.enabled') &&
                in_array($level, config('threat-detection.notifications.notify_levels', ['high']))
            ) {
                $notificationQueue[] = ['type' => $type, 'level' => $level];
            }

            // Sanitize log output to prevent log injection via newlines/control chars
            $safeType = str_replace(["\n", "\r", "\t"], ' ', $type);
            $safeUrl = str_replace(["\n", "\r", "\t"], ' ', $storedUrl);
            // Written with the row (after the response, when the row is), not here:
            // a line in laravel.log before every refusal was a file write the
            // visitor waited for.
            $logLines[] = "[{$level}] Threat Detected: [{$safeType}] from {$ip} ({$safeUrl}) [confidence: {$confidence['score']}%]";

            // Dispatch event so users can hook in with custom listeners
            $this->announce(new ThreatDetected($logData, $ip, $level));
        }

        // Batch write: one INSERT or one queue job for all threats in this request
        if (!empty($batchLogData)) {
            $this->recorder->store(
                $ip,
                $batchLogData,
                array_keys($seenTypes),
                !empty($notificationQueue) ? ['url' => $storedUrl, 'user_agent' => $storedUserAgent] : null,
                $defer,
                $mustLog,
                $logLines
            );
            $request->attributes->set('threat-detection:recorded', true);
        }
    }

    /**
     * What a request with these findings comes to, by the settings in force now.
     *
     * Used while a request is being inspected, and by the readiness report on
     * what the log kept of it: one place, so the two cannot disagree.
     *
     * @param  array<int, array{0: string, 1: string, 2: string, 3: string}>  $findings  [label, level, source, type]
     * @param  array<string, array<int, int>>  $ruleIdsByLabel
     */
    public function judge(array $findings, array $ruleIdsByLabel, string $requestId = ''): Decision
    {
        return $this->decisions->decide(
            $findings,
            $ruleIdsByLabel,
            $requestId,
            fn (array $ids): int => $this->leastParanoid($ids),
            $this->blockParanoiaLevel(),
            fn (array $ids): bool => $this->onlyExposure($ids),
        );
    }

    /**
     * Labels that stay reported on an /api/ route even at a severity the route
     * filter drops.
     *
     * The filter exists to quiet the low and medium noise API clients make
     * (scripted user agents, odd headers). But SSRF, path traversal and local
     * file inclusion are *medium*, and an API is precisely where a URL or a file
     * name arrives as a parameter, so the filter was silencing the attacks an
     * API is most exposed to. Matched as a substring of the label.
     *
     * @var array<int, string>
     */
    private const NEVER_SUPPRESSED = ['SSRF', 'Directory Traversal', 'LFI'];

    private function isNeverSuppressed(string $label): bool
    {
        $keywords = config('threat-detection.api_route_filtering.never_suppress', self::NEVER_SUPPRESSED);

        foreach ((array) $keywords as $keyword) {
            if (is_string($keyword) && $keyword !== '' && stripos($label, $keyword) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Write down a finding that is not a pattern match: a rate limit that was
     * exceeded, a login lock, a scanner.
     *
     * It goes through the same door as every other detection (redacted URL,
     * exclusions, the five-minute deduplication, the Slack alert for high
     * severity, the ThreatDetected event), so it appears in the dashboard and the
     * exports like the rest and can be excluded like the rest. Never throws: a
     * finding that cannot be written must not take the request with it.
     *
     * @param  string  $source  the tag in the stored type, `[limits] Label`
     * @param  string  $action  `logged`, `would_block` or `blocked`
     */
    public function recordFinding(Request $request, string $label, string $level, string $source, string $action, int $confidence = 70): void
    {
        try {
            $ip = $this->clientIp($request);
            $type = "[{$source}] {$label}";
            $ruleId = Findings::idFor($label, $source);
            $url = $this->redactor->storable($this->requestUrl($request));

            if ($this->exclusionRuleService->isExcluded($type, $url, $ruleId === null ? [] : [$ruleId])) {
                return;
            }

            if ($this->recorder->isRecentlyLogged($ip, $type)) {
                return;
            }

            $requestId = (string) ($request->attributes->get('threat-detection:request-id') ?? Str::ulid());
            $storedUrl = $this->redactor->bounded($this->redactor->redactUrl($url));
            $storedUserAgent = $this->redactor->bounded($this->redactor->storable($request->userAgent() ?? 'N/A'));
            $now = now();

            $row = [
                'ip_address' => $ip,
                'url' => $storedUrl,
                'user_agent' => $storedUserAgent,
                'type' => $type,
                'payload' => $this->browserMarks($request),
                'threat_level' => $level,
                'confidence_score' => $confidence,
                'confidence_label' => $this->confidenceScorer->scoreToLabel($confidence),
                'action_taken' => $action,
                'rule_ids' => $ruleId === null ? null : (string) $ruleId,
                'anomaly_score' => $this->decisions->weights()[$level] ?? 0,
                'request_id' => $requestId,
                'user_id' => $this->signedInUserId($request),
                'created_at' => $now,
                'updated_at' => $now,
            ];

            $notify = config('threat-detection.notifications.enabled')
                && in_array($level, (array) config('threat-detection.notifications.notify_levels', ['high']), true)
                ? ['url' => $storedUrl, 'user_agent' => $storedUserAgent]
                : null;

            $this->recorder->store($ip, [$row], [$type], $notify, (bool) $request->attributes->get('threat-detection:defer', false));
            $request->attributes->set('threat-detection:recorded', true);

            $this->announce(new ThreatDetected($row, $ip, $level));
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a finding could not be recorded: ' . $e->getMessage());
        }
    }

    /**
     * The headers a browser adds by itself, for a row that has no matched segment to
     * store: they tell a limit that stops scripts from one that is too low for people.
     * Only the values a browser can send are kept, so nothing here is the client's own.
     */
    private function browserMarks(Request $request): ?string
    {
        $site = strtolower(trim((string) $request->headers->get('Sec-Fetch-Site')));
        $marks = array_filter([
            'sec-fetch-site' => in_array($site, ['same-origin', 'same-site', 'cross-site', 'none'], true) ? $site : null,
            'upgrade-insecure-requests' => $request->headers->get('Upgrade-Insecure-Requests') === '1' ? '1' : null,
        ]);

        return $marks === [] ? null : 'HEADERS: ' . json_encode($marks);
    }

    /**
     * What the firewall concluded about a request it has already inspected: its
     * anomaly score, the rules behind it, and whether the score reaches the
     * threshold. Null when the request matched nothing (or was never inspected,
     * because detection is off or the client is whitelisted).
     *
     * Read-only. This does not scan anything; call it from code that runs after
     * the detection middleware (a terminating callback, a later middleware).
     */
    public function decisionFor(Request $request): ?Decision
    {
        $decision = $request->attributes->get('threat-detection:decision');

        return $decision instanceof Decision ? $decision : null;
    }

    /**
     * The ids behind each label: the rule of every pattern match, and the id of
     * a finding that is not a rule (an upload, a probe, an oversized body).
     *
     * @param  array<int, array{label: string, rule_id?: int|null}>  $contextMatches
     * @param  array<int, array{0: string, 1: string, 2: string}>  $threats
     * @return array<string, array<int, int>>
     */
    private function ruleIdsByLabel(array $contextMatches, array $threats): array
    {
        $ids = [];

        foreach ($contextMatches as $match) {
            if (isset($match['rule_id'])) {
                $ids[$match['label']][$match['rule_id']] = $match['rule_id'];
            }
        }

        foreach ($threats as [$label, , $source]) {
            $id = Findings::idFor($label, $source);

            if ($id !== null) {
                $ids[$label][$id] = $id;
            }
        }

        return array_map(static fn (array $list): array => array_values($list), $ids);
    }

    /**
     * Whether every rule behind a finding only reports a credential in the request
     * (the `token` category), which counts towards a refusal only alongside
     * something else. See DecisionEngine.
     *
     * @param  array<int, int>  $ids
     */
    private function onlyExposure(array $ids): bool
    {
        foreach ($ids as $id) {
            if ($this->catalogue->rules()->find($id)?->category !== 'token') {
                return false;
            }
        }

        return true;
    }

    /**
     * The most precise (least paranoid) of a set of rules. A finding may cause a
     * block if any rule behind it is precise enough, and one that has no rule
     * behind it at all (a probe, an upload) is treated as precise.
     *
     * @param  array<int, int>  $ids
     */
    private function leastParanoid(array $ids): int
    {
        $least = 4;

        foreach ($ids as $id) {
            $rule = $this->catalogue->rules()->find($id);
            $least = min($least, $rule === null ? 1 : $rule->paranoia);
        }

        return $least;
    }

    /** The noisiest rule that may count towards a block (firewall.paranoia_level, 1 to 4). */
    private function blockParanoiaLevel(): int
    {
        $level = filter_var(config('threat-detection.firewall.paranoia_level', 2), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 4]]);

        return $level === false ? 2 : $level;
    }

    /**
     * Rule ids as the comma-separated text the column holds, whole ids only.
     * Cut at the column's width a number could be left half-written, which is a
     * wrong id rather than a missing one.
     *
     * @param  array<int, int>  $ids
     */
    private function joinRuleIds(array $ids): ?string
    {
        $text = '';

        foreach ($ids as $id) {
            $next = $text === '' ? (string) $id : $text . ',' . $id;

            if (strlen($next) > 255) {
                break;
            }

            $text = $next;
        }

        return $text === '' ? null : $text;
    }

    /**
     * The name of the route this request will be dispatched to, if it has one.
     *
     * The middleware is global, so it runs before routing and the request has no
     * route yet. Matching it here is the same lookup the router will make, and
     * it dispatches nothing.
     */
    private function routeNameOf(Request $request): ?string
    {
        try {
            return app('router')->getRoutes()->match($request)->getName();
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * A URL that names an internal address in a disguised form, unless a
     * pattern has already reported an SSRF for this request.
     *
     * @param  array<string, array<mixed>>  $data
     * @param  array<int, array{0: string, 1: string, 2: string}>  $patternThreats
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    private function obfuscatedSsrf(array $data, array $patternThreats): array
    {
        foreach ($patternThreats as [$label]) {
            if (str_contains($label, 'SSRF')) {
                return [];
            }
        }

        return $this->ssrf->inspect($data);
    }

    /**
     * "Oversized Request Segment" for a body the builder read only the ends of.
     * The matcher reports the same label for a segment that outgrew the scan
     * windows; this covers the body that was never buffered whole.
     *
     * @param  array<int, string>  $truncated
     * @param  array<int, array{0: string, 1: string, 2: string}>  $patternThreats
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    private function truncationThreats(array $truncated, array $patternThreats, string $mode): array
    {
        if ($truncated === [] || $mode === 'relaxed' || !config('threat-detection.scan.flag_oversized', true)) {
            return [];
        }

        foreach ($patternThreats as [$label]) {
            if ($label === self::OVERSIZED_LABEL) {
                return [];
            }
        }

        $level = config('threat-detection.scan.oversized_level', 'medium');

        return [[self::OVERSIZED_LABEL, in_array($level, ['low', 'medium', 'high'], true) ? $level : 'medium', 'middleware']];
    }

    /**
     * A Host header that is not one of scan.allowed_hosts. Off until the list
     * is set: an application answers to its own names, and only its operator
     * knows them.
     *
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    private function unexpectedHost(Request $request): array
    {
        $allowed = array_filter((array) config('threat-detection.scan.allowed_hosts', []), 'is_string');

        if ($allowed === []) {
            return [];
        }

        $host = strtolower((string) preg_replace('/:\d+$/', '', (string) $request->server->get('HTTP_HOST', '')));

        if ($host === '') {
            return [];
        }

        foreach ($allowed as $pattern) {
            if (fnmatch(strtolower($pattern), $host)) {
                return [];
            }
        }

        return [['Host Header Mismatch', 'medium', 'middleware']];
    }

    /**
     * Dispatch one of the package's events, isolated from its listeners.
     *
     * Listeners are the application's code. ThreatDetected goes out before
     * the batch is written and DdosThresholdExceeded before pattern
     * detection runs, so a listener that threw — its own bug, its own
     * dependency down — used to take the batch, or the request's patterns,
     * with it. It is logged instead, every time, as the application's error.
     */
    private function announce(object $event): void
    {
        try {
            event($event);
        } catch (\Throwable $e) {
            self::logQuietly('error', 'Threat detection: a listener for ' . class_basename($event) . ' failed, and the detection was '
                . 'recorded without it: ' . $this->redactor->storable($e->getMessage()));
        }
    }

    /**
     * The request's URL, even when Symfony will not build it.
     *
     * fullUrl() validates the Host header and throws on an invalid one. It
     * was the first thing detection did, so a malformed Host ended detection
     * before anything was written — and an application route that never
     * builds a URL of its own still answered the request. The raw request
     * line is used instead, and the refused Host is kept, escaped by the
     * caller, as evidence.
     */
    private function requestUrl(Request $request): string
    {
        try {
            return $request->fullUrl();
        } catch (\Throwable) {
            // isSecure() reads forwarded headers too, and can refuse the same
            // way; the scheme is the least of what this row needs.
            try {
                $scheme = $request->isSecure() ? 'https' : 'http';
            } catch (\Throwable) {
                $scheme = 'http';
            }

            return $scheme . '://' . (string) $request->server->get('HTTP_HOST', '') . $request->getRequestUri();
        }
    }

    /**
     * The client's address.
     *
     * Delegates to ClientIpResolver, which believes CF-Connecting-IP only when
     * the connection comes from a Cloudflare range and otherwise falls back to
     * the request's own (TrustProxies-aware) address, never throwing.
     */
    public function clientIp(Request $request): string
    {
        return $this->clientIps->resolve($request);
    }

    /**
     * Who is signed in, or null when that cannot be found out.
     *
     * Asked once per detecting request, and it runs the application's guard
     * — its user provider, its database. It is metadata on the row; a guard
     * that throws must not cost the row itself.
     */
    private function signedInUserId(Request $request): int|string|null
    {
        try {
            // A session guard that nothing has used yet, before the session has
            // started, knows nobody: asking it would build it (about 0.4 ms of
            // every detection) to read an empty session. The global firewall always
            // runs then. A guard already in use (a login, actingAs, onceBasic), a
            // started session or a token guard is asked as before.
            $guard = config('auth.defaults.guard');

            if (is_string($guard) && config("auth.guards.{$guard}.driver") === 'session'
                && !Auth::hasResolvedGuards()
                && !($request->hasSession() && $request->session()->isStarted())) {
                return null;
            }

            return UserKey::from(Auth::id());
        } catch (\Throwable) {
            return null;
        }
    }

    /** Reported when a segment is larger than the scan budget, so the rest went unread. */
    public const OVERSIZED_LABEL = PatternMatcher::OVERSIZED_LABEL;

    /** Reported in place of silence when a detection pattern cannot be evaluated. */
    public const PATTERN_FAILURE_LABEL = PatternMatcher::PATTERN_FAILURE_LABEL;

    /**
     * Match the built-in and custom patterns against request segments.
     *
     * @param  array<string, string>  $segments  path, query, body, headers, raw
     * @return array<int, array{label: string, threat_level: string, source: string, context: string, fingerprint?: string, variant?: string}>
     */
    public function detectThreatPatternsWithContext(array $segments, string $source = 'default', bool $isAuthPath = false): array
    {
        return $this->matcher->scan($segments, $source, $isAuthPath);
    }

    /**
     * Match the patterns against one opaque string.
     *
     * @return array<int, array{0: string, 1: string, 2: string}> [label, level, source] tuples
     */
    public function detectThreatPatterns(string $payload, string $source = 'default', bool $isAuthPath = false): array
    {
        return $this->matcher->scanPayload($payload, $source, $isAuthPath);
    }

    /**
     * The built-in patterns, regex => label.
     *
     * @return array<string, string>
     */
    public function getDefaultThreatPatterns(): array
    {
        return $this->catalogue->getDefaultThreatPatterns();
    }

    /**
     * Drop every process-lifetime cache. Config changes (custom_patterns,
     * threat_levels, probe paths) are read once and memoised for speed, so a
     * runtime change — a test switching config, or a deploy under Octane —
     * needs this to take effect.
     */
    public static function flushCaches(): void
    {
        PatternCatalogue::flushCaches();
        PatternMatcher::flushCaches();
        ThreatRecorder::flushCaches();
        Redactor::flushCaches();
        UserAgentClassifier::flushCaches();
        DdosMonitor::flushCaches();
        BanStore::flushCaches();
        EnforcementState::flushCaches();
        Escalator::flushCaches();
        ClientIpResolver::flushCaches();
    }

    private function logDdosThreat(Request $request, string $ip, string $url, string $userAgent): void
    {
        $type = '[ddos] Excessive Requests';
        $level = 'high';

        if ($this->recorder->isRecentlyLogged($ip, $type)) {
            return;
        }

        // Mark only after the write succeeds. v1.3.1 made this change for the
        // main detection path but not for this one, so a failed DDoS insert
        // still muted the flood for five minutes.
        try {
            DB::table(config('threat-detection.table_name', 'threat_logs'))->insert([
                'ip_address' => $ip,
                // A flood is still a request, and its query string can carry a
                // credential like any other. This row skipped redaction
                // entirely because it is written on its own path.
                'url' => $this->redactor->bounded($this->redactor->redactUrl($url)),
                'user_agent' => $this->redactor->bounded($userAgent),
                'type' => $type,
                'payload' => 'Request frequency exceeded threshold',
                'threat_level' => $level,
                'confidence_score' => 90,
                'confidence_label' => 'very_high',
                'user_id' => $this->signedInUserId($request),
                'created_at' => now(),
                'updated_at' => now(),
            ]);
        } catch (\Throwable $e) {
            $this->recorder->reportWriteFailure($e);
            throw $e;
        }

        $this->recorder->markAsLogged($ip, $type);

        // Dispatched after the write, not before it. Same throttle as the log
        // row, so a flood notifies listeners once per window rather than once
        // per request — and a listener never fires for a threat that failed to
        // record, which the pre-rebase ordering allowed.
        $this->announce(new DdosThresholdExceeded(
            $ip,
            $this->ddosRequestCount($ip),
            $this->ddos->threshold(),
            $this->ddos->windowSeconds()
        ));

        self::logQuietly('warning', "[$level] DDoS Threat Detected: $ip exceeded threshold.");
    }

    /**
     * The IP's request count in the current DDoS window: a read-only peek at
     * the counter the detection middleware maintains, so it never inflates
     * the count it reports. Counts only requests that reached detection
     * (skip_paths, whitelisted and disabled requests are never counted), and
     * stays 0 on cache drivers where DDoS detection is disabled.
     */
    public function ddosRequestCount(string $ip): int
    {
        return $this->ddos->requestCount($ip);
    }

    /**
     * Whether the IP is over the configured DDoS threshold right now.
     *
     * Read-only counterpart of the internal flood check, for operators who want
     * to refuse over-threshold clients (e.g. a 429 with Retry-After) from their
     * own middleware: the package itself never refuses.
     */
    public function isDdosThresholdExceeded(string $ip): bool
    {
        return $this->ddos->isOverThreshold($ip);
    }

    /*
     * Reporting lives in ThreatCorrelationService. These delegate so the
     * facade and existing call sites keep working unchanged.
     */

    /**
     * @return array<string, mixed>
     */
    public function getIpStatistics(string $ip): array
    {
        return $this->correlation->getIpStatistics($ip);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function detectCoordinatedAttacks(int $timeWindowMinutes = 15, int $minIpCount = 3): array
    {
        return $this->correlation->detectCoordinatedAttacks($timeWindowMinutes, $minIpCount);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function detectAttackCampaigns(int $hoursBack = 24): array
    {
        return $this->correlation->detectAttackCampaigns($hoursBack);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function detectRapidAttacks(int $minutesBack = 5, int $minThreshold = 10): array
    {
        return $this->correlation->detectRapidAttacks($minutesBack, $minThreshold);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function detectMutationChains(int $minutesBack = 60, int $minVariants = 5): array
    {
        return $this->correlation->detectMutationChains($minutesBack, $minVariants);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function detectPayloadClusters(int $minutesBack = 60, int $minActors = 3, int $minFingerprints = 2): array
    {
        return $this->correlation->detectPayloadClusters($minutesBack, $minActors, $minFingerprints);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function detectRetryBursts(int $minutesBack = 60, int $minPayloads = 5): array
    {
        return $this->correlation->detectRetryBursts($minutesBack, $minPayloads);
    }

    /**
     * @return array<string, int>
     */
    public function getCorrelationSummary(): array
    {
        return $this->correlation->getCorrelationSummary();
    }
}
