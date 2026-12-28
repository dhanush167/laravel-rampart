<?php

namespace Dhanush167\ThreatDetection\Firewall;

use Dhanush167\ThreatDetection\Detection\UserAgentClassifier;
use Dhanush167\ThreatDetection\Rules\DecisionEngine;
use Dhanush167\ThreatDetection\Services\ConfidenceScorer;
use Dhanush167\ThreatDetection\Services\ExclusionRuleService;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Auth\Middleware\AuthenticateWithBasicAuth;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;

/**
 * Who would be refused if enforcement were on, and who among them may be a real
 * visitor.
 *
 * Monitor mode writes down each request it would have refused. This reads them
 * back and judges each one again by the settings in force now, so what has been
 * excluded or whitelisted since no longer counts. Then it points at the ones that
 * look like people using the site. Whether they are is for a person to say: an
 * attacker can sign in too, and what a customer pastes into a form can be an
 * attack letter for letter.
 *
 * It reads the log and changes nothing.
 *
 * @phpstan-type Cause array{type: string, label: string, source: string, level: string, weight: int, rules: array<int, int>}
 * @phpstan-type Person array{ip: string, at: string, path: string, requests: int, users: array<string, int>, browser: bool, days: array<string, true>, marked: int, login: int, causes: array<string, Cause>}
 * @phpstan-type Doubt array{label: string, page: string|null, only: string|null, users: array<int, string>, signed: int, browsers: int, days: int, marked: int, login: int, requests: int, at: string, ip: string, path: string, causes: array<int, Cause>}
 */
final class Readiness
{
    /** What to send the home page, as `q`, to see whether the firewall is there. */
    public const TEST = '<script>alert(1)</script>';

    /** An attack moves on. An app, a partner or a payment service is back another day. */
    private const DAYS = 2;

    /** A finding is written once per address in five minutes. In seconds, with a little to spare. */
    private const DEDUPLICATED = 360;

    /** Refused for wrong passwords, and for minutes. That is as meant, also for somebody who forgot theirs. */
    private const LOGIN_LOCKS = ['Login Locked', 'Brute Force Login Attempt', 'Credential Stuffing'];

    private int $requests = 0;

    private int $refused = 0;

    private int $excused = 0;

    /** @var array<string, true> */
    private array $addresses = [];

    /** @var array<string, array{requests: int, addresses: array<string, true>, users: array<string, true>}> by label */
    private array $reasons = [];

    /** @var array<string, array{label: string, route: Route|null, people: array<string, Person>}> by page and label */
    private array $cases = [];

    /** @var array<string, array{why: string, requests: int}> by address */
    private array $shared = [];

    /** @var array<string, array<string, array{at: int, cause: Cause}>> what was last written down, by address and type */
    private array $recent = [];

    /** @var array<int, \stdClass> */
    private array $active = [];

    /** @var array<string, int> what a finding of each level adds to the score */
    private array $weights = [];

    /** @var array<string, Route|null> */
    private array $routes = [];

    public function __construct(
        private readonly ThreatDetectionService $detector,
        private readonly ExclusionRuleService $exclusions,
        private readonly EnforcementState $state,
        private readonly Escalator $escalator,
        private readonly ConfidenceScorer $scorer,
        private readonly UserAgentClassifier $agents,
        private readonly Router $router,
    ) {}

    /**
     * @return array{
     *     requests: int,
     *     refused: int,
     *     addresses: int,
     *     excused: int,
     *     reasons: array<string, array{requests: int, addresses: int, users: int}>,
     *     doubts: array<int, Doubt>,
     *     shared: array<string, array{why: string, requests: int}>
     * }
     */
    public function review(\DateTimeInterface $since): array
    {
        $this->requests = $this->refused = $this->excused = 0;
        $this->addresses = $this->reasons = $this->cases = $this->shared = $this->recent = $this->routes = [];
        $this->active = $this->exclusions->getActiveRules();
        $this->weights = (new DecisionEngine)->weights();

        $waiting = [];

        foreach ($this->rows($since) as $row) {
            $waiting[(string) $row->request_id][] = $row;

            // What one request left is written at once, or nearly.
            if (count($waiting) > 200) {
                $this->weigh(array_shift($waiting));
            }
        }

        foreach ($waiting as $rows) {
            $this->weigh($rows);
        }

        $reasons = array_map(static fn (array $reason): array => [
            'requests' => $reason['requests'],
            'addresses' => count($reason['addresses']),
            'users' => count($reason['users']),
        ], $this->reasons);

        uasort($reasons, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);

        return [
            'requests' => $this->requests,
            'refused' => $this->refused,
            'addresses' => count($this->addresses),
            'excused' => $this->excused,
            'reasons' => $reasons,
            'doubts' => $this->doubts(),
            'shared' => $this->shared,
        ];
    }

    /** @return iterable<\stdClass> */
    private function rows(\DateTimeInterface $since): iterable
    {
        $table = (string) config('threat-detection.table_name', 'threat_logs');
        $first = DB::table($table)->where('created_at', '>=', $since)->min('id');

        if ($first === null) {
            return [];
        }

        $from = $since->format('Y-m-d H:i:s');

        // The date is looked up once and then checked here, so that a large log is
        // read along its primary key and not sorted again for every thousand rows.
        return DB::table($table)
            ->where('id', '>=', $first)
            ->whereIn('action_taken', ['would_block', 'blocked'])
            ->whereNotNull('request_id')
            ->select('id', 'request_id', 'created_at', 'ip_address', 'url', 'user_agent', 'type', 'threat_level', 'payload', 'rule_ids', 'anomaly_score', 'action_taken', 'user_id', 'is_false_positive')
            ->lazyById(1000)
            ->filter(static fn (\stdClass $row): bool => (string) $row->created_at >= $from);
    }

    /**
     * @param  non-empty-array<int, \stdClass>  $rows  everything one request left in the log
     */
    private function weigh(array $rows): void
    {
        $row = $rows[0];
        $ip = (string) $row->ip_address;
        $url = (string) $row->url;
        $path = $this->pathOf($url);
        $payload = $this->first($rows, 'payload');
        $sent = preg_match('/^(BODY|FILES): /m', $payload) === 1;
        $route = $this->routeFor($url, $path, $sent);
        $actor = ClientIpResolver::actorKey($ip);

        [$found, $missing] = $this->findings($rows, $actor);
        $causes = $this->exempt($ip, $path) ? [] : $this->causes($found, $missing, $url, $route?->getName());

        if ($causes === []) {
            $this->excused++;

            return;
        }

        $label = $causes[0]['label'];
        $page = $route?->uri() . "\n";
        $user = $this->first($rows, 'user_id');

        // Somebody who sends the same thing to the same page again is one case, also
        // when there is more in it this time.
        foreach ($causes as $cause) {
            if (isset($this->cases[$page . $cause['label']]['people'][$actor])) {
                $label = $cause['label'];

                break;
            }
        }

        $this->requests++;
        $this->refused += $row->action_taken === 'blocked' ? 1 : 0;
        $this->addresses[$actor] = true;
        $this->reasons[$label] ??= ['requests' => 0, 'addresses' => [], 'users' => []];
        $this->reasons[$label]['requests']++;
        $this->reasons[$label]['addresses'][$actor] = true;

        if ($user !== '') {
            $this->reasons[$label]['users'][$user] = true;
        }

        if (($why = $this->shared[$ip]['why'] ?? $this->escalator->sharedAddress($ip)) !== null) {
            $this->shared[$ip] = ['why' => $why, 'requests' => ($this->shared[$ip]['requests'] ?? 0) + 1];
        }

        // The site's owner, trying it out as the report asks for.
        if ($path === '' && rawurldecode((string) parse_url($url, PHP_URL_QUERY)) === 'q=' . self::TEST) {
            return;
        }

        // What is asked of a page that does not exist is no loss, but too many requests are.
        $agent = (string) $row->user_agent;
        $counts = $route !== null || $causes[0]['source'] === 'limits';
        $browser = $counts && !in_array($label, self::LOGIN_LOCKS, true) && $this->agents->classify($agent) === [] && $this->mayBeABrowser($agent, $payload, $url);
        $returns = $route !== null && $sent && !$this->scorer->isAttackToolUserAgent($agent);
        $marked = $this->first($rows, 'is_false_positive') !== '';

        // Most of the log is scripts asking for pages that do not exist. They are
        // counted, and only what could be a person is looked at more closely.
        if ($user === '' && !$browser && !$returns && !$marked) {
            return;
        }

        $case = $page . $label;
        $this->cases[$case] ??= ['label' => $label, 'route' => $route, 'people' => []];

        $person = $this->cases[$case]['people'][$actor]
            ?? ['ip' => $ip, 'at' => '', 'path' => '', 'requests' => 0, 'users' => [], 'browser' => false, 'days' => [], 'marked' => 0, 'login' => 0, 'causes' => []];

        $person['ip'] = $ip;
        $person['at'] = (string) $row->created_at;
        $person['path'] = $path;
        $person['requests']++;
        $person['browser'] = $person['browser'] || $browser;
        $person['marked'] += (int) $marked;

        if ($user !== '') {
            $person['users'][$user] = ($person['users'][$user] ?? 0) + 1;
        }

        if ($returns) {
            $person['days'][substr((string) $row->created_at, 0, 10)] = true;
        }

        // A request that was refused never reached its session, so nobody can say
        // who sent it. Where the page is, says something.
        if ($browser && $row->action_taken === 'blocked' && $this->needsLogin($route)) {
            $person['login']++;
        }

        foreach ($causes as $cause) {
            $known = $person['causes'][$cause['label']]['rules'] ?? [];
            $cause['rules'] = array_values(array_unique([...$known, ...$cause['rules']]));
            $person['causes'][$cause['label']] = $cause;
        }

        $this->cases[$case]['people'][$actor] = $person;
    }

    /**
     * Everything that was found in one request, and how much of its score that leaves
     * unexplained.
     *
     * A finding is written once per address in five minutes, so part of what a request
     * was refused for may stand with an earlier one. The score tells that there was
     * more, and the heaviest that fits is taken to be it.
     *
     * @param  non-empty-array<int, \stdClass>  $rows
     * @return array{0: array<string, Cause>, 1: int}
     */
    private function findings(array $rows, string $actor): array
    {
        $at = (int) strtotime((string) $rows[0]->created_at);
        $recent = array_filter($this->recent[$actor] ?? [], static fn (array $one): bool => $at - $one['at'] <= self::DEDUPLICATED);
        uasort($recent, static fn (array $a, array $b): int => [$b['cause']['weight'], $b['at']] <=> [$a['cause']['weight'], $a['at']]);

        $found = [];
        $score = $known = 0;

        foreach ($rows as $row) {
            $cause = $this->cause($row);
            $found[$cause['type']] = $cause;

            if ($cause['source'] !== 'limits') {
                $score = max($score, (int) $row->anomaly_score);
                $known += $cause['weight'];
                $this->recent[$actor][$cause['type']] = ['at' => $at, 'cause' => $cause];
            }
        }

        $missing = max(0, $score - $known);

        foreach ($recent as $type => $one) {
            if (!isset($found[$type]) && $one['cause']['weight'] <= $missing) {
                $found[$type] = $one['cause'];
                $missing -= $one['cause']['weight'];
            }
        }

        if (count($this->recent) > 5000) {
            $this->recent = array_filter($this->recent, static fn (array $all): bool => $at - max([0, ...array_column($all, 'at')]) <= self::DEDUPLICATED);
        }

        return [$found, $missing];
    }

    /**
     * What would have to be excluded for this request to be let through now, and no
     * more than that. Nothing, when it would be let through as it is.
     *
     * @param  array<string, Cause>  $found
     * @return array<int, Cause>
     */
    private function causes(array $found, int $missing, string $url, ?string $routeName): array
    {
        // A limit refuses by itself, and excluding it quiets the row, not the limit.
        $limits = array_filter($found, static fn (array $cause): bool => $cause['source'] === 'limits');
        $found = array_filter(
            array_diff_key($found, $limits),
            fn (array $cause): bool => !$this->exclusions->isExcludedBy($this->active, $cause['type'], $url, $cause['rules'], static fn (): ?string => $routeName)
        );
        $causes = [];

        // Each time the one that matters most. Going by severity instead would name
        // what only counts beside an attack (a key in the request, a User-Agent), and
        // letting that through as well would be a hole for nothing.
        while ($found !== [] && $this->excess($found, $missing) >= 0) {
            $left = [];

            foreach (array_keys($found) as $type) {
                $left[$type] = $this->excess(array_diff_key($found, [$type => true]), $missing);
            }

            $worst = array_keys($left, min($left), true)[0];
            $causes[] = $found[$worst];
            unset($found[$worst]);
        }

        return [...$causes, ...array_values($limits)];
    }

    /**
     * How far over the threshold this is. Below zero, it is let through.
     *
     * @param  array<string, Cause>  $found
     */
    private function excess(array $found, int $missing): int
    {
        $findings = $rules = [];

        foreach ($found as $cause) {
            $findings[] = [$cause['label'], $cause['level'], $cause['source'], $cause['type']];
            $rules[$cause['label']] = $cause['rules'];
        }

        $decision = $this->detector->judge($findings, $rules);

        // Some of it only counts beside something else. If anything is missing, there was something else.
        return ($missing > 0 ? $decision->score + $missing : $decision->blockScore) - $decision->threshold;
    }

    /** @return Cause */
    private function cause(\stdClass $row): array
    {
        $type = (string) $row->type;
        $level = (string) $row->threat_level;
        $named = preg_match('/^\[([^\]]*)\]\s*(.+)$/s', $type, $m) === 1;

        return [
            'type' => $type,
            'label' => $named ? $m[2] : $type,
            'source' => $named ? $m[1] : '',
            'level' => $level,
            'weight' => $this->weights[$level] ?? 0,
            'rules' => array_values(array_filter(array_map('intval', explode(',', (string) $row->rule_ids)))),
        ];
    }

    /** Whether enforcement would leave this request alone now, whatever is in it. */
    private function exempt(string $ip, string $path): bool
    {
        if ($this->detector->isWhitelisted($ip) || $this->detector->isBypassed($ip) || $this->state->onlyMonitors($path)) {
            return true;
        }

        foreach ((array) config('threat-detection.skip_paths', []) as $skip) {
            if (is_string($skip) && fnmatch($skip, $path)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a browser may have sent it. Browsers put Sec-Fetch-* on everything
     * they send over HTTPS, and scripts that call themselves one seldom do.
     */
    private function mayBeABrowser(string $agent, string $payload, string $url): bool
    {
        if (preg_match('#^(Mozilla|Opera)/#', $agent) !== 1 || $payload === '') {
            return false;
        }

        // Behind a long form or address the headers did not fit in the row.
        if (preg_match('/^HEADERS: (\{.*\})$/m', $payload, $m) !== 1) {
            return true;
        }

        return str_contains($m[1], '"sec-fetch-')
            || (str_starts_with($url, 'http://') && str_contains($m[1], '"upgrade-insecure-requests"'))
            || $this->isTooOldToSaySo($agent, $m[1]);
    }

    /**
     * Whether this is a browser that never sends Sec-Fetch-*: Safari before 16.4, which
     * is as far as some iPhones still in use can be updated, and Opera Mini. Scripts
     * borrow these names too, but ask for anything where a browser asks for a page.
     */
    private function isTooOldToSaySo(string $agent, string $headers): bool
    {
        $old = str_contains($agent, 'Opera Mini/')
            || (preg_match('#\((?:iPhone|iPad|iPod|Macintosh).*?(?:OS |Version/)(\d+)[._](\d+)#', $agent, $m) === 1 && version_compare("{$m[1]}.{$m[2]}", '16.4', '<'));

        return $old && preg_match('#"accept":"[^*"]#', $headers) === 1;
    }

    /**
     * The first of these rows that has something in this column, as text.
     *
     * @param  array<int, \stdClass>  $rows
     */
    private function first(array $rows, string $column): string
    {
        foreach ($rows as $row) {
            if (is_scalar($row->{$column}) && $row->{$column} !== false && !in_array((string) $row->{$column}, ['', '0'], true)) {
                return (string) $row->{$column};
            }
        }

        return '';
    }

    /** The path as the firewall's own lists see it: as it was sent, without the folder the site is in. */
    private function pathOf(string $url): string
    {
        $path = ltrim((string) parse_url($url, PHP_URL_PATH), '/');
        $folder = $this->folder();

        return $folder !== '' && str_starts_with($path . '/', $folder . '/') ? ltrim(substr($path, strlen($folder)), '/') : $path;
    }

    /** The folder the site is served from (`app.url` is https://example.com/shop), or nothing. */
    private function folder(): string
    {
        return trim((string) parse_url((string) config('app.url'), PHP_URL_PATH), '/');
    }

    /** The route that serves this page, or null when there is no such page. */
    private function routeFor(string $url, string $path, bool $sent): ?Route
    {
        $origin = preg_match('#^https?://[^/?\#]+#i', $url, $m) === 1 ? $m[0] : 'http://localhost';
        $page = $origin . '/' . $path;
        $key = ($sent ? '+' : '-') . $page;

        if (count($this->routes) > 5000) {
            $this->routes = [];
        }

        return array_key_exists($key, $this->routes) ? $this->routes[$key] : $this->routes[$key] = $this->match($page, $sent);
    }

    private function match(string $page, bool $sent): ?Route
    {
        // The log does not say which method it was, only whether something was sent.
        foreach ($sent ? ['POST', 'PUT', 'PATCH', 'DELETE'] : ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as $method) {
            try {
                $route = $this->router->getRoutes()->match(Request::create($page, $method));

                return $route->isFallback ? null : $route;
            } catch (MethodNotAllowedHttpException) {
                continue;
            } catch (\Throwable) {
                return null;
            }
        }

        return null;
    }

    private function needsLogin(?Route $route): bool
    {
        try {
            foreach ($route === null ? [] : $this->router->gatherRouteMiddleware($route) as $middleware) {
                $class = is_string($middleware) ? explode(':', $middleware)[0] : '';

                if (is_a($class, Authenticate::class, true) || is_a($class, AuthenticateWithBasicAuth::class, true)) {
                    return true;
                }
            }
        } catch (\Throwable) {
            // A controller that cannot be built here says nothing about the page.
        }

        return false;
    }

    /**
     * The pattern an exclusion for this page would take, or null when there is none
     * to give: the home page, and a route that takes any path at all.
     *
     * Made from the application's own route and never from the request. The
     * requester chose that path, and could choose one that covers the whole site.
     */
    private function patternFor(?Route $route): ?string
    {
        $uri = trim((string) $route?->uri(), '/');

        if ($uri === '' || preg_match('#^(\{[^}]+\}/?)+$#', $uri) === 1) {
            return null;
        }

        $pattern = preg_replace(['#/?\{[^}]+\?\}#', '#\{[^}]+\}#'], '*', $uri);

        return ltrim($this->folder() . '/' . $pattern, '/');
    }

    /** @return array<int, Doubt> what may be real use, the clearest and then the most frequent first */
    private function doubts(): array
    {
        $doubts = [];

        foreach ($this->cases as $case) {
            $signedIn = array_filter($case['people'], static fn (array $p): bool => $p['users'] !== []);
            $marked = array_filter($case['people'], static fn (array $p): bool => $p['marked'] > 0);
            $login = array_filter($case['people'], static fn (array $p): bool => $p['login'] > 0);
            $browsers = array_filter($case['people'], static fn (array $p): bool => $p['browser'] && $p['users'] === []);
            $returning = array_filter($case['people'], static fn (array $p): bool => !$p['browser'] && $p['users'] === [] && count($p['days']) >= self::DAYS);

            $people = $signedIn + $marked + $login + $browsers + $returning;

            if ($people === []) {
                continue;
            }

            $users = $causes = [];
            $last = ['at' => '', 'ip' => '', 'path' => ''];

            foreach ($people as $person) {
                $users += $person['users'];

                if ($person['at'] >= $last['at']) {
                    $last = ['at' => $person['at'], 'ip' => $person['ip'], 'path' => $person['path']];
                }
            }

            // What the clearest of them need, and not what everybody else on that page
            // sent as well: that may have been an attack.
            foreach ($signedIn + $marked ?: $people as $person) {
                foreach ($person['causes'] as $label => $cause) {
                    $cause['rules'] = array_values(array_unique([...($causes[$label]['rules'] ?? []), ...$cause['rules']]));
                    $causes[$label] = $cause;
                }
            }

            $doubts[] = [
                'label' => $case['label'],
                'page' => $case['route']?->uri(),
                'only' => $this->patternFor($case['route']),
                'users' => array_map('strval', array_keys($users)),
                'signed' => array_sum(array_map(static fn (array $p): int => array_sum($p['users']), $signedIn)),
                'browsers' => count($browsers),
                'days' => max([0, ...array_map(static fn (array $p): int => count($p['days']), array_values($returning))]),
                'marked' => array_sum(array_column($marked, 'marked')),
                'login' => array_sum(array_column($login, 'login')),
                'requests' => array_sum(array_column($people, 'requests')),
                ...$last,
                'causes' => array_values($causes),
            ];
        }

        usort($doubts, static fn (array $a, array $b): int => [$b['signed'] + $b['marked'] > 0, $b['requests']] <=> [$a['signed'] + $a['marked'] > 0, $a['requests']]);

        return $doubts;
    }
}
