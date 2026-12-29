<?php

namespace Dhanush167\ThreatDetection\Tests\Feature;

use Dhanush167\ThreatDetection\Detection\PatternCatalogue;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Dhanush167\ThreatDetection\Rules\Findings;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Tests\FirewallTestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Yaml\Yaml;

/**
 * The attack corpus: tests/Corpus/attacks/*.yaml, one real request per case.
 *
 * Each request goes through FirewallMiddleware, registered globally as an
 * application would, in enforce mode with the shipped defaults. A case names the
 * rule ids that must fire, and may say whether the request must be refused. See
 * tests/Corpus/README.md for the format.
 */
class AttackCorpusTest extends FirewallTestCase
{
    public const DIRECTORY = __DIR__ . '/../Corpus/attacks';

    protected function setUp(): void
    {
        parent::setUp();

        $this->app->make(Kernel::class)->pushMiddleware(FirewallMiddleware::class);
        Route::any('/{any}', fn () => 'ok')->where('any', '.*');
    }

    /**
     * @return array<string, array<string, mixed>> file => cases
     */
    public static function corpus(): array
    {
        $files = [];

        foreach (glob(self::DIRECTORY . '/*.yaml') ?: [] as $path) {
            $files[basename($path, '.yaml')] = (array) (Yaml::parseFile($path)['cases'] ?? []);
        }

        return $files;
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function cases(): array
    {
        $cases = [];

        foreach (self::corpus() as $file => $list) {
            foreach ($list as $case) {
                $cases["{$file}: {$case['id']}"] = [$case];
            }
        }

        return $cases;
    }

    /**
     * Send one case. Shared with the coverage test and the legitimate corpus.
     *
     * @param  array<string, mixed>  $request
     */
    public static function send(FirewallTestCase $test, array $request, string $ip): TestResponse
    {
        $method = strtoupper((string) ($request['method'] ?? 'GET'));
        $uri = (string) ($request['path'] ?? '/corpus');
        $query = [];

        if (isset($request['query'])) {
            $query[] = http_build_query(self::expand($request['query']), '', '&', PHP_QUERY_RFC3986);
        }

        if (isset($request['raw_query'])) {
            $query[] = (string) self::expand($request['raw_query']);
        }

        if ($query !== []) {
            $uri .= '?' . implode('&', $query);
        }

        $server = ['REMOTE_ADDR' => $ip];

        foreach ((array) ($request['headers'] ?? []) as $name => $value) {
            $key = strtoupper(str_replace('-', '_', (string) $name));
            $server[in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true) ? $key : 'HTTP_' . $key] = (string) self::expand($value);
        }

        $content = null;

        if (isset($request['json'])) {
            $content = json_encode(self::expand($request['json']), JSON_UNESCAPED_SLASHES);
            $server['CONTENT_TYPE'] = 'application/json';
        } elseif (isset($request['body'])) {
            $content = (string) self::expand($request['body']);
            $server['CONTENT_TYPE'] = (string) ($request['content_type'] ?? 'text/plain');
        } elseif (isset($request['form']) && !isset($request['files'])) {
            // As a browser sends it. Without the encoded body a form skips the
            // rules that read the request before it is decoded.
            $content = http_build_query((array) self::expand($request['form']));
            $server['CONTENT_TYPE'] = 'application/x-www-form-urlencoded';
        }

        if ($content !== null) {
            $server['CONTENT_LENGTH'] = (string) strlen($content);
        }

        $files = [];

        foreach ((array) ($request['files'] ?? []) as $file) {
            $path = tempnam(sys_get_temp_dir(), 'corpus');
            file_put_contents($path, (string) self::expand($file['content'] ?? ''));
            $files[(string) ($file['field'] ?? 'upload')] = new UploadedFile($path, (string) $file['filename'], (string) ($file['mime'] ?? 'application/octet-stream'), null, true);
        }

        return $test->call($method, $uri, (array) self::expand($request['form'] ?? []), (array) ($request['cookies'] ?? []), $files, $server, $content);
    }

    /**
     * `{{pad:N}}` in any string becomes N bytes of filler, so a case can say
     * "behind 70 KB of padding" without carrying it.
     */
    public static function expand(mixed $value): mixed
    {
        if (is_array($value)) {
            return array_map(self::expand(...), $value);
        }

        if (!is_string($value)) {
            return $value;
        }

        return (string) preg_replace_callback('/\{\{pad:(\d+)\}\}/', static fn (array $m): string => str_repeat('a', (int) $m[1]), $value);
    }

    /** An address of its own for each case, so one case's strikes never ban the next. */
    public static function addressFor(string $id): string
    {
        $hash = crc32($id);

        return '198.51.' . ($hash % 100) . '.' . (intdiv($hash, 100) % 250 + 1);
    }

    /**
     * Every rule id the request was found to match: the decision's, and those on
     * the rows written for it.
     *
     * @return array<int, int>
     */
    public static function ruleIdsOf(TestResponse $response): array
    {
        $ids = app(ThreatDetectionService::class)->decisionFor($response->baseRequest)?->ruleIds ?? [];

        foreach (DB::table('threat_logs')->pluck('rule_ids') as $list) {
            foreach (array_filter(explode(',', (string) $list)) as $id) {
                $ids[] = (int) $id;
            }
        }

        return array_values(array_unique(array_map('intval', $ids)));
    }

    /** @param  array<string, mixed>  $overrides  keys under threat-detection. */
    public static function configure(array $overrides): void
    {
        foreach ($overrides as $key => $value) {
            config(["threat-detection.{$key}" => $value]);
        }
    }

    #[Test]
    #[DataProvider('cases')]
    public function the_attack_is_detected(array $case): void
    {
        self::configure((array) ($case['config'] ?? []));

        $response = self::send($this, (array) $case['request'], (string) ($case['client_ip'] ?? self::addressFor((string) $case['id'])));
        $found = self::ruleIdsOf($response);

        foreach ((array) ($case['expect']['rules'] ?? []) as $id) {
            $this->assertContains((int) $id, $found, "{$case['id']} ({$case['title']}): rule {$id} did not fire; found [" . implode(', ', $found) . ']');
        }

        if (array_key_exists('refused', (array) $case['expect'])) {
            $refused = in_array($response->getStatusCode(), [403, 429], true);
            $this->assertSame((bool) $case['expect']['refused'], $refused, "{$case['id']} ({$case['title']}): expected " . ($case['expect']['refused'] ? 'a refusal' : 'no refusal') . ", got {$response->getStatusCode()}");
        }
    }

    /**
     * Ids that no single request in this corpus can show, and why. Anything not
     * here needs a case: a rule that cannot be shown firing on a real request
     * is a rule that may not fire at all.
     */
    public const NO_CASE = [
        8019599 => 'Encoded XSS Detected: normalisation decodes %3C before any rule sees it, so the decoded <script is what matches (120005). The rule cannot match and is kept only because its id is permanent.',
        8431334 => 'API High Limit Request: needs the path and the query string in one string, and no scanned segment holds both.',
        910002 => 'Pattern Evaluation Failure: needs a rule whose regex fails to run. tests/Feature/PatternFailureTest.php',
        910020 => 'Excessive Requests: a flood, many requests. tests/Feature/PassiveInvariantTest.php and RuleEngineEndToEndTest',
        910050 => 'Rate Limit Exceeded: many requests. tests/Feature/RateLimitPoliciesTest.php',
        910051 => 'Login Locked: many failed logins. tests/Feature/LoginAbuseTest.php',
        910052 => 'Brute Force Login Attempt: many failed logins. tests/Feature/LoginAbuseTest.php',
        910053 => 'Credential Stuffing: many failed logins. tests/Feature/LoginAbuseTest.php',
        910054 => 'Distributed Login Attack: many failed logins. tests/Feature/LoginAbuseTest.php',
        910055 => 'Scanner Behaviour: a run of 404s or probes. tests/Feature/BotAndScannerDetectionTest.php',
    ];

    #[Test]
    public function every_rule_and_finding_has_a_case(): void
    {
        // Every pack switched on, so its rules are counted too.
        config(['threat-detection.regional_packs.india' => true, 'threat-detection.llm_log_safety.detect_injection' => true]);

        $ids = array_map(static fn ($rule): int => $rule->id, (new PatternCatalogue)->rules()->all());
        $ids = [...$ids, ...array_values(PatternCatalogue::evasionRuleIds()), ...Findings::ids()];

        $covered = [];

        foreach (self::corpus() as $cases) {
            foreach ($cases as $case) {
                foreach ((array) ($case['expect']['rules'] ?? []) as $id) {
                    $covered[(int) $id] = true;
                }
            }
        }

        $missing = array_values(array_filter(array_unique($ids), static fn (int $id): bool => !isset($covered[$id]) && !isset(self::NO_CASE[$id])));
        sort($missing);

        $this->assertSame([], $missing, 'these rule ids have no case in tests/Corpus/attacks; add one (see tests/Corpus/README.md)');

        foreach (array_keys(self::NO_CASE) as $id) {
            $this->assertArrayNotHasKey($id, $covered, "rule {$id} has a case now: take it off NO_CASE");
        }
    }

    #[Test]
    public function every_case_is_well_formed_and_unique(): void
    {
        $ids = [];

        foreach (self::corpus() as $file => $cases) {
            $this->assertNotEmpty($cases, "{$file}.yaml has no cases");

            foreach ($cases as $case) {
                foreach (['id', 'title', 'request', 'expect'] as $key) {
                    $this->assertArrayHasKey($key, $case, "a case in {$file}.yaml has no {$key}");
                }

                $this->assertNotContains($case['id'], $ids, "case id {$case['id']} is used twice");
                $ids[] = $case['id'];
                $this->assertTrue(isset($case['expect']['rules']) || isset($case['expect']['refused']), "{$case['id']} expects nothing");
            }
        }
    }
}
