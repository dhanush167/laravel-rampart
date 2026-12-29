<?php

namespace Dhanush167\ThreatDetection\Detection;

use Dhanush167\ThreatDetection\Support\ClientIpResolver;
use Illuminate\Http\Request;

/**
 * Reads a request into the pieces that are scanned: its path, query string,
 * body and headers, each JSON-encoded, plus the raw still-encoded query and
 * body that only the evasion patterns see.
 *
 * `safe_fields` and `safe_paths` are applied here, so a field the operator has
 * exempted is never scanned and never stored.
 */
class PayloadBuilder
{
    /**
     * json_encode flags used for every segment.
     * JSON_INVALID_UTF8_SUBSTITUTE ensures a single malformed byte (e.g. an
     * appended %FF evasion attempt) does not make json_encode() return false
     * and silently blank the whole segment.
     */
    public const SEGMENT_JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    /**
     * A segment as JSON, and never as false.
     *
     * json_encode() can refuse a value (a non-finite float, a depth bomb), and a
     * false segment is skipped by the scan: an attacker who could make it fail
     * would hide the payload. So when strict encoding fails, encode what can be
     * encoded, which substitutes the offending value and keeps the rest.
     */
    public function encode(mixed $data): string
    {
        return json_encode($data, self::SEGMENT_JSON_FLAGS)
            ?: (json_encode($data, self::SEGMENT_JSON_FLAGS | JSON_PARTIAL_OUTPUT_ON_ERROR) ?: '');
    }

    /**
     * Largest raw body worth buffering. A segment is scanned up to its window
     * budget (about 60 KB, see ScanWindows), so this exists purely to bound
     * memory: getContent() materialises the whole stream, and for content
     * types nothing else parses (text/plain,
     * application/xml, octet-stream) this would otherwise be the first and
     * only reader — turning a large upload into a memory spike on every
     * request. A body over the cap is skipped; its decoded counterpart is
     * still scanned by the query/body segments.
     */
    private const MAX_RAW_BODY_BYTES = 65536;

    /**
     * How much of each end of a body is kept when it is too big to read whole.
     *
     * An XML document declares its entities in the first bytes, and a
     * multi-part text payload tends to end with what the sender wanted read, so
     * the two ends are what matter. Two halves together stay inside the scan
     * budget, so what is kept is all scanned.
     */
    private const BODY_HALF_BYTES = 29000;

    /** Most entries the reduction will look at: it must not be a way to make the scan expensive. */
    private const MAX_REDUCED_LEAVES = 5000;

    /** Cookies the framework issues and the browser sends back unchanged. */
    private const FRAMEWORK_COOKIES = ['XSRF-TOKEN', 'laravel_session', 'remember_*'];

    public function build(Request $request): RequestPayload
    {
        // 'raw' is built last and scanned last — see detectThreatPatternsWithContext().
        $segments = ['path' => '', 'query' => '', 'body' => '', 'headers' => '', 'cookies' => '', 'referer' => '', 'params' => '', 'raw' => ''];
        $data = [];
        $truncated = [];
        $safeFields = config('threat-detection.safe_fields', []);
        $safePaths = config('threat-detection.safe_paths', []);

        // The request path itself. Roughly twenty shipped patterns are
        // path-shaped (/.env, /.git/, /actuator, vendor/phpunit/phpunit,
        // /users/<id>/delete); without this segment they could only ever match
        // when the path fragment appeared inside a query or body *value*.
        // safe_fields/safe_paths are field-oriented and do not apply here.
        //
        // Skipped when the probe tracker already flagged this request. Probe
        // tracking (v1.3.0, path list extended in v1.3.1) is the package's
        // first-class answer for known recon paths and reports a better label
        // at a higher severity; scanning the path again would just add a
        // second, weaker row for the same request. The pattern engine still
        // covers everything the fixed probe list misses — a nested
        // /deep/path/vendor/phpunit/... does not match the '/vendor/phpunit/*'
        // probe entry, but does match the pattern.
        if (!$request->attributes->get('threat-detection:probe')) {
            $segments['path'] = '/' . ltrim($request->path(), '/');
        }

        $queryData = $request->query();
        if (!empty($queryData)) {
            if (!empty($safeFields)) {
                $queryData = array_diff_key($queryData, array_flip($safeFields));
            }
            if (!empty($safePaths)) {
                $queryData = $this->stripSafePaths($queryData, $safePaths, '');
            }
            if (!empty($queryData)) {
                [$segments['query'], $queryData] = $this->scanSegment($queryData, 'query', $truncated);
                if ($queryData !== []) {
                    $data['query'] = $queryData;
                }
            }
        }

        // Parameter names as the client sent them. PHP rewrites the spaces and
        // dots in a name to underscores before the application sees it, so an
        // injection in a name arrives with its spaces gone and matches nothing.
        $names = $this->rewrittenParameterNames($request);
        if ($names !== []) {
            $segments['params'] = $this->encode($names);
        }

        // Body: form fields for standard requests, decoded JSON for JSON requests.
        // $request->post() only returns the form-data bag, so JSON API bodies
        // (Content-Type: application/json) must be read via $request->json().
        $contentType = strtolower((string) $request->header('Content-Type', ''));
        $isMultipart = str_contains($contentType, 'multipart/form-data');
        $isForm = str_contains($contentType, 'application/x-www-form-urlencoded');

        if ($request->isJson()) {
            $postData = (array) $request->json()->all();
        } else {
            $postData = $request->post();
        }

        if (!empty($postData)) {
            // For multipart file uploads, only scan non-file form fields
            if ($isMultipart) {
                $fileKeys = array_keys($request->allFiles());
                $postData = array_diff_key($postData, array_flip($fileKeys));
            }
            if (!empty($safeFields)) {
                $postData = array_diff_key($postData, array_flip($safeFields));
            }
            if (!empty($safePaths)) {
                $postData = $this->stripSafePaths($postData, $safePaths, '');
            }
            if (!empty($postData)) {
                [$segments['body'], $postData] = $this->scanSegment($postData, 'body', $truncated);
                if ($postData !== []) {
                    $data['body'] = $postData;
                }
            }
        } elseif (!$isMultipart && !$isForm) {
            // Nothing was parsed out of the body: XML, plain text, GraphQL,
            // JSON that does not parse, anything else. It used to reach only
            // the evasion patterns, so an XXE document or an injection in a
            // text/plain body matched nothing. Read as text and scanned like
            // every other segment.
            [$text, $cut] = $this->boundedBody($request);

            if ($text !== '') {
                $segments['body'] = $this->encode(['raw' => $text]);
                $data['body'] = ['raw' => $text];

                if ($cut) {
                    $truncated[] = 'body';
                }
            }
        }

        // 'authorization' is excluded so ordinary authenticated traffic
        // (Bearer/JWT tokens) is not logged as a high-severity token threat.
        // 'referer' and 'origin' are scanned as their own segment below, where
        // only attack patterns apply. The header that proves a request came
        // through the operator's Cloudflare zone is a secret of the operator's.
        $headers = collect($request->headers->all())
            ->except(['cookie', 'authorization', 'x-xsrf-token', 'accept-language', 'accept-encoding', 'connection', 'host', 'referer', 'origin', ClientIpResolver::secretHeader()])
            ->map(fn (array $values) => implode('; ', array_slice($values, 0, 10)));

        if ($headers->isNotEmpty()) {
            $segments['headers'] = $this->encode($headers);
            $data['headers'] = $headers->all();
        }

        // The values a browser sends without being asked. Attacks do arrive in
        // them (a cookie an application reads raw, a Referer written to a log
        // or an admin page), and none of them was ever scanned.
        $cookies = $this->scannableCookies($request);
        if ($cookies !== []) {
            [$segments['cookies'], $cookies] = $this->scanSegment($cookies, 'cookies', $truncated);
            if ($cookies !== []) {
                $data['cookies'] = $cookies;
            }
        }

        $ambient = array_filter([
            'referer' => $request->headers->get('referer'),
            'origin' => $request->headers->get('origin'),
        ], static fn ($value): bool => is_string($value) && $value !== '');

        if ($ambient !== []) {
            $segments['referer'] = $this->encode($ambient);
            $data['referer'] = $ambient;
        }

        $segments['raw'] = $this->buildRawSegment($request);

        return new RequestPayload($segments, $data, $truncated);
    }

    /**
     * A segment ready to scan, and the structured data it was built from.
     *
     * Small data is encoded whole, as before. Data larger than the scan can
     * read is *reduced* to the entries that could hold an attack, because the
     * alternative lets padding win: a segment is read in a bounded number of
     * windows, so a payload placed after enough filler is never reached, and
     * filler is free. Dropping what the cheap pre-screen already clears keeps
     * every entry that matters, wherever it sits and however many clean ones
     * surround it. If the survivors are still too many to read, the scan
     * reports the segment as oversized, as it always did.
     *
     * A segment that had to be reduced is also reported as oversized: that
     * much data in one request is a signal in its own right, whether or not
     * anything in it matched.
     *
     * @param  array<mixed>  $structured
     * @param  array<int, string>  $truncated  names the segment here when it was reduced
     * @return array{0: string, 1: array<mixed>}
     */
    private function scanSegment(array $structured, string $name, array &$truncated): array
    {
        $encoded = $this->encode($structured);

        if (strlen($encoded) <= ScanWindows::budget()) {
            return [$encoded, $structured];
        }

        $truncated[] = $name;
        $reduced = $this->reduceForScan($structured);

        return $reduced === [] ? ['', []] : [$this->encode($reduced), $reduced];
    }

    /**
     * The entries of a structure that could hold an attack, trimmed to fit the
     * scan budget fairly.
     *
     * Two steps. The cheap pre-screen drops what cannot hold an attack. What is
     * left is then fitted to the budget by *water-filling*: small entries are
     * kept whole, and entries too big for an equal share split what remains,
     * keeping the start and the end of each.
     *
     * The second step is what makes the first safe. The pre-screen alone is
     * beaten by one semicolon: filler that looks suspicious is kept, and a
     * single such field can spend the whole budget and push a payload in another
     * field out of reach. With a fair share, the size of one field cannot
     * starve another, and a payload in a small field is read whatever surrounds
     * it. What an attacker can still do is send more small suspicious fields
     * than the budget holds, which costs them a very large request and is
     * reported as oversized.
     *
     * @param  array<mixed>  $data
     * @return array<mixed>
     */
    private function reduceForScan(array $data): array
    {
        $leaves = [];
        $this->collectSuspiciousLeaves($data, [], $leaves, new PatternCatalogue);

        if ($leaves === []) {
            return [];
        }

        // Smallest first, so the share left for the large ones is known by the
        // time they are reached. The index keeps equal sizes in request order.
        usort($leaves, static fn (array $x, array $y): int => [$x['size'], $x['index']] <=> [$y['size'], $y['index']]);

        // The JSON structure around the values takes some of the budget too.
        $remaining = (int) (ScanWindows::budget() * 0.8);
        $count = count($leaves);
        $reduced = [];

        foreach ($leaves as $position => $leaf) {
            $share = max(64, intdiv($remaining, $count - $position));
            $value = $leaf['value'];

            if (strlen($value) > $share) {
                $half = intdiv($share, 2);
                $value = substr($value, 0, $half) . ' ' . substr($value, -$half);
            }

            $remaining = max(0, $remaining - strlen($value) - strlen((string) end($leaf['path'])));

            $this->setAtPath($reduced, $leaf['path'], $value);
        }

        return $reduced;
    }

    /**
     * Put a value into a nested array at the end of a path of keys, creating
     * the arrays on the way.
     *
     * @param  array<mixed>  $tree
     * @param  array<int, int|string>  $path
     */
    private function setAtPath(array &$tree, array $path, string $value): void
    {
        $key = array_shift($path);

        if ($key === null) {
            return;
        }

        if ($path === []) {
            $tree[$key] = $value;

            return;
        }

        if (!isset($tree[$key]) || !is_array($tree[$key])) {
            $tree[$key] = [];
        }

        $this->setAtPath($tree[$key], $path, $value);
    }

    /**
     * @param  array<mixed>  $data
     * @param  array<int, int|string>  $path
     * @param  array<int, array{path: array<int, int|string>, value: string, size: int, index: int}>  $leaves
     */
    private function collectSuspiciousLeaves(array $data, array $path, array &$leaves, PatternCatalogue $catalogue): void
    {
        foreach ($data as $key => $value) {
            // A bound on the work this step itself can be made to do.
            if (count($leaves) >= self::MAX_REDUCED_LEAVES) {
                return;
            }

            $here = [...$path, $key];

            if (is_array($value)) {
                $this->collectSuspiciousLeaves($value, $here, $leaves, $catalogue);

                continue;
            }

            if (!is_string($value) && !is_int($value) && !is_float($value)) {
                continue;
            }

            $text = (string) $value;

            if ($catalogue->hasSuspiciousCharacters($text) || $catalogue->hasSuspiciousCharacters((string) $key)) {
                $leaves[] = ['path' => $here, 'value' => $text, 'size' => strlen($text), 'index' => count($leaves)];
            }
        }
    }

    /**
     * The request body as text, bounded.
     *
     * Up to MAX_RAW_BODY_BYTES it is read whole. Beyond that only the two ends
     * are read, from the stream, so a large body is never buffered in memory
     * just to be scanned; the second element says that happened.
     *
     * @return array{0: string, 1: bool} the text, and whether the middle was left out
     */
    private function boundedBody(Request $request): array
    {
        $length = (int) ($request->server->get('CONTENT_LENGTH') ?: 0);

        try {
            if ($length > 0 && $length <= self::MAX_RAW_BODY_BYTES) {
                return [(string) $request->getContent(), false];
            }

            $stream = $request->getContent(true);

            if (!is_resource($stream)) {
                $content = (string) $stream;

                return strlen($content) > self::MAX_RAW_BODY_BYTES
                    ? [substr($content, 0, self::BODY_HALF_BYTES) . "\n" . substr($content, -self::BODY_HALF_BYTES), true]
                    : [$content, false];
            }

            if ($length > self::MAX_RAW_BODY_BYTES) {
                $head = (string) stream_get_contents($stream, self::BODY_HALF_BYTES);

                if (stream_get_meta_data($stream)['seekable']) {
                    $tail = (string) stream_get_contents($stream, self::BODY_HALF_BYTES, $length - self::BODY_HALF_BYTES);
                } else {
                    // A stream that cannot seek is read through, keeping only
                    // the last bytes: time proportional to the body (which the
                    // web server already bounds), memory not.
                    $tail = '';

                    while (!feof($stream)) {
                        $tail .= (string) fread($stream, 8192);

                        if (strlen($tail) > self::BODY_HALF_BYTES * 2) {
                            $tail = substr($tail, -self::BODY_HALF_BYTES);
                        }
                    }

                    $tail = substr($tail, -self::BODY_HALF_BYTES);
                }

                return [$head . "\n" . $tail, true];
            }

            // No declared length (chunked): read to the cap, and no further.
            $content = (string) stream_get_contents($stream, self::MAX_RAW_BODY_BYTES + 1);

            return strlen($content) > self::MAX_RAW_BODY_BYTES
                ? [substr($content, 0, self::MAX_RAW_BODY_BYTES), true]
                : [$content, false];
        } catch (\Throwable) {
            return ['', false];
        }
    }

    /**
     * Cookies worth scanning: the ones an application could be reading raw.
     *
     * The framework's own (the session, the XSRF token, remember-me) and
     * anything that is a Laravel-encrypted payload are skipped. The encrypted
     * payload is base64 of {"iv":…}, which begins "eyJ" and so looks exactly
     * like a JWT; and a value the application can only read after decrypting it
     * is not one an attacker can use to carry a payload.
     *
     * @return array<string, mixed>
     */
    private function scannableCookies(Request $request): array
    {
        if (!config('threat-detection.scan.cookies.enabled', true)) {
            return [];
        }

        $skip = array_merge(self::FRAMEWORK_COOKIES, (array) config('threat-detection.scan.cookies.skip', []));
        $session = config('session.cookie');

        if (is_string($session) && $session !== '') {
            $skip[] = $session;
        }

        $cookies = [];

        foreach ($request->cookies->all() as $name => $value) {
            $name = (string) $name;

            foreach ($skip as $pattern) {
                if (is_string($pattern) && fnmatch($pattern, $name)) {
                    continue 2;
                }
            }

            if (is_string($value) && $this->looksEncrypted($value)) {
                continue;
            }

            $cookies[$name] = $value;
        }

        return $cookies;
    }

    /** Whether a value is the base64 JSON envelope Laravel's encrypter produces. */
    private function looksEncrypted(string $value): bool
    {
        if (strlen($value) < 80 || preg_match('~^[A-Za-z0-9+/=_-]+$~', $value) !== 1) {
            return false;
        }

        $json = base64_decode($value, true);

        if ($json === false) {
            return false;
        }

        $envelope = json_decode($json, true);

        return is_array($envelope) && isset($envelope['iv'], $envelope['mac']);
    }

    /**
     * Query parameter names that PHP rewrites, as the client wrote them.
     *
     * PHP turns a space or a dot in a name into an underscore. Names without
     * either are already in the query segment exactly as sent, so only these
     * need reading again.
     *
     * @return array<int, string>
     */
    private function rewrittenParameterNames(Request $request): array
    {
        $queryString = (string) ($request->server->get('QUERY_STRING') ?? '');

        if ($queryString === '' || !preg_match('/[ .+]|%20|%2e/i', $queryString)) {
            return [];
        }

        $names = [];

        foreach (explode('&', $queryString) as $pair) {
            $name = urldecode(explode('=', $pair, 2)[0]);

            if ($name !== '' && (str_contains($name, ' ') || str_contains($name, '.'))) {
                $names[] = $name;
            }

            if (count($names) >= 50) {
                break;
            }
        }

        return $names;
    }

    /**
     * The request as it arrived, still percent-encoded.
     *
     * The evasion patterns for %00, %0d%0a and %0a can only fire here: every
     * other segment is built from $request->query()/post(), which Laravel has
     * already URL-decoded, so a single-encoded null byte reaches them as a raw
     * NUL and a single-encoded CRLF as real control characters — neither of
     * which the literal "%00"/"%0d%0a" patterns can match.
     */
    private function buildRawSegment(Request $request): string
    {
        $parts = [];

        $queryString = (string) ($request->server->get('QUERY_STRING') ?? '');
        if ($queryString === '') {
            $queryString = (string) ($request->getQueryString() ?? '');
        }
        if ($queryString !== '') {
            $parts[] = $queryString;
        }

        $body = $this->rawBody($request);
        if (str_contains(strtolower((string) $request->header('Content-Type', '')), 'application/x-www-form-urlencoded')) {
            $body = $this->withoutTypedLineBreaks($body);
        }
        if ($body !== '') {
            $parts[] = $body;
        }

        return implode("\n", $parts);
    }

    /**
     * An urlencoded form body without the line breaks a person types.
     *
     * %0D%0A is how a browser sends Enter in a textarea, so in a form it is not
     * an injection by itself, as it is in a URL. It stays where a header follows
     * it that nobody types into a message and that response splitting and mail
     * injection need. Headers that read as ordinary words ("Location:", "To:")
     * are left out: they start a line in real messages.
     *
     * A break that was encoded twice, or typed as "%0a", is still seen: this
     * looks at one layer of encoding only.
     */
    private function withoutTypedLineBreaks(string $body): string
    {
        return preg_replace(
            '/(?:%0d)?%0a(?!(?:\+|%20|%09){0,8}(?:(?:set-cookie|bcc|content-(?:type|length|disposition|transfer-encoding)|transfer-encoding|mime-version)(?:\+|%20|%09){0,8}(?:%3a|:)|http(?:%2f|\/)\d))/i',
            '+',
            $body
        ) ?? $body;
    }

    private function rawBody(Request $request): string
    {
        // Multipart bodies are not readable from php://input, and file content
        // is not worth scanning byte-for-byte; skip them.
        if (str_contains($request->header('Content-Type', ''), 'multipart/form-data')) {
            return '';
        }

        // No declared length (chunked transfer) means no way to bound the read
        // before making it, so decline rather than gamble.
        $length = (int) ($request->server->get('CONTENT_LENGTH') ?: 0);

        if ($length <= 0 || $length > self::MAX_RAW_BODY_BYTES) {
            return '';
        }

        try {
            // The length check above already bounds this at MAX_RAW_BODY_BYTES;
            // scanWindows() is what bounds how much of it is scanned.
            return substr((string) $request->getContent(), 0, self::MAX_RAW_BODY_BYTES);
        } catch (\Throwable $e) {
            return '';
        }
    }

    /**
     * Recursively remove any entry whose dot-notation path matches a safe_paths
     * pattern (fnmatch — e.g. "search.query", "filters.*.value"). Path-aware
     * false-positive control: exempt one specific field's value in a nested
     * JSON/form body without exempting that key name everywhere it appears.
     *
     * @param  array<mixed>  $data
     * @param  array<int, string>  $safePaths
     * @return array<mixed>
     */
    private function stripSafePaths(array $data, array $safePaths, string $prefix): array
    {
        $out = [];
        foreach ($data as $key => $value) {
            $path = $prefix === '' ? (string) $key : $prefix . '.' . $key;
            foreach ($safePaths as $sp) {
                if (fnmatch($sp, $path)) {
                    continue 2;
                }
            }
            if (is_array($value)) {
                $child = $this->stripSafePaths($value, $safePaths, $path);
                if (!empty($child)) {
                    $out[$key] = $child;
                }
            } else {
                $out[$key] = $value;
            }
        }

        return $out;
    }
}
