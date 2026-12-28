<?php

namespace Dhanush167\ThreatDetection\Limits;

use Dhanush167\ThreatDetection\Support\PathMatcher;
use Illuminate\Http\Request;

/**
 * One named rate limit, as configured.
 */
final class LimitPolicy
{
    /**
     * @param  array<int, string>  $by  what a client is: 'ip', 'user', or 'field:<name>'
     * @param  array<int, string>|null  $paths  fnmatch patterns; null for every path
     * @param  array<int, string>|null  $methods  upper-case; null for every method
     */
    public function __construct(
        public readonly string $name,
        public readonly int $limit,
        public readonly int $per,
        public readonly array $by,
        public readonly ?array $paths,
        public readonly ?array $methods,
    ) {}

    /** Whether the limit depends on who is signed in, which only the route middleware knows. */
    public function needsUser(): bool
    {
        return in_array('user', $this->by, true);
    }

    public function appliesTo(Request $request, string $uri): bool
    {
        if ($this->methods !== null && !in_array($request->getMethod(), $this->methods, true)) {
            return false;
        }

        return $this->paths === null || PathMatcher::matches($this->paths, $uri);
    }

    /**
     * Read the configured policies, skipping (and reporting through $problems)
     * any that cannot be used. A nonsense policy is dropped rather than guessed
     * at: one that limited the wrong thing would be worse than none.
     *
     * @param  array<int, string>  $problems
     * @return array<string, LimitPolicy>
     */
    public static function fromConfig(mixed $configured, array &$problems = []): array
    {
        $policies = [];

        foreach (is_array($configured) ? $configured : [] as $name => $spec) {
            $name = (string) $name;

            if (!is_array($spec)) {
                $problems[] = "policy '{$name}' is not an array";

                continue;
            }

            $limit = filter_var($spec['limit'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            $per = filter_var($spec['per'] ?? 60, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 86400]]);

            if ($limit === false || $per === false) {
                $problems[] = "policy '{$name}' needs a whole 'limit' of 1 or more and a 'per' of 1 to 86400 seconds";

                continue;
            }

            $by = [];

            foreach ((array) ($spec['by'] ?? 'ip') as $part) {
                if (is_string($part) && ($part === 'ip' || $part === 'user' || preg_match('/^field:[A-Za-z0-9_.\-]+$/', $part) === 1)) {
                    $by[] = $part;
                } else {
                    $problems[] = "policy '{$name}' has an unknown 'by' of " . (is_scalar($part) ? "'{$part}'" : gettype($part));
                }
            }

            $paths = isset($spec['paths']) ? array_values(array_filter((array) $spec['paths'], 'is_string')) : null;
            $methods = isset($spec['methods']) ? array_values(array_map('strtoupper', array_filter((array) $spec['methods'], 'is_string'))) : null;

            $policies[$name] = new self(
                $name,
                $limit,
                $per,
                $by === [] ? ['ip'] : array_values(array_unique($by)),
                $paths === [] ? null : $paths,
                $methods === [] ? null : $methods,
            );
        }

        return $policies;
    }
}
