<?php

namespace Dhanush167\ThreatDetection\Detection;

use Dhanush167\ThreatDetection\Services\RegionalPacks;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * Decides what of a request is allowed to reach the database.
 *
 * Detecting is not storing. The log would otherwise become a second cleartext
 * copy of the passwords, tokens and identifiers it exists to warn about, so
 * before a row is written:
 *
 *  - values under a credential field name are masked, in the structured data
 *    before it is encoded (every value type and depth, no regex to get wrong)
 *    and again in text form for query strings and URLs;
 *  - text that was never parsed (XML, plain text, JSON with a syntax error), or
 *    that carries a document inside one value (a JSON string in a field, an
 *    inline GraphQL query), is searched for the same names in the notations
 *    such text uses;
 *  - the value matched by any pattern listed in `redact.labels` (or belonging
 *    to an enabled regional pack) is masked;
 *  - control and bidirectional characters are made visible, and invalid UTF-8
 *    replaced, so a stored value cannot repaint a terminal or crash an insert;
 *  - stored values are bounded.
 *
 * Redaction fails closed: when a regex cannot be evaluated the whole text is
 * masked, because keeping it would leave exactly the cleartext this removes.
 */
class Redactor
{
    use LogsQuietly;

    public function __construct(private PatternCatalogue $catalogue) {}

    /** @var string|null Alternation of configured credential field names */
    private static ?string $sensitiveFieldAlternation = null;

    /** @var array<string, true>|null normalised field name => true */
    private static ?array $sensitiveFieldNames = null;

    /** @var array<string, string[]>|null label => regexes, built once */
    private static ?array $labelRegexMap = null;

    /**
     * The field names masked when config does not say otherwise.
     *
     * Duplicated from config/threat-detection.php on purpose. mergeConfigFrom()
     * merges top-level keys only, so an application that published its config
     * before this list existed keeps its own 'redact' block wholesale and would
     * never receive the new key — which would leave exactly the installs that
     * have been storing cleartext passwords still storing them, silently,
     * after upgrading. A security default has to live in code, where an
     * upgrade actually delivers it; config then overrides rather than enables.
     *
     * An explicit empty array in config still switches it off, because that is
     * a deliberate statement rather than an absent key.
     */
    private const DEFAULT_SENSITIVE_FIELDS = [
        'password', 'password_confirmation', 'current_password', 'new_password',
        'old_password', 'passwd', 'pwd',
        'secret', 'client_secret', 'api_key', 'apikey', 'api_secret', 'private_key',
        'token', '_token', 'access_token', 'refresh_token', 'id_token', 'auth_token',
        'csrf_token', 'xsrf_token', 'session_id', 'sessionid', 'phpsessid', 'authorization',
        'card_number', 'credit_card', 'cvv', 'cvc', 'pin', 'otp',
    ];

    /**
     * The most of a URL or User-Agent that is stored, in bytes.
     *
     * Both columns are TEXT: 65,535 bytes on MySQL, where a strict connection
     * rejects anything longer — and it rejects the whole INSERT, which carries
     * every detection in the request. Header size is the web server's limit,
     * not this package's, and escaping grows a control byte to four
     * characters, so the stored copy is bounded here. 8 KB is what nginx and
     * Apache accept by default, so ordinary traffic is never cut.
     */
    private const MAX_STORED_BYTES = 8192;

    private const TRUNCATION_MARK = '…[truncated]';

    /** How many documents inside documents are opened when looking for credentials. */
    private const MAX_NESTED_DOCUMENTS = 4;

    /**
     * Which of the labels that fired this request are marked as sensitive.
     *
     * @param  array<int, array{0: string, 1: string, 2: string}>  $threats
     * @return string[]
     */
    public function sensitiveLabelsAmong(array $threats): array
    {
        if (!config('threat-detection.redact.enabled', true)) {
            return [];
        }

        $sensitive = [...(array) config('threat-detection.redact.labels', []), ...RegionalPacks::labels()];

        if (empty($sensitive) || empty($threats)) {
            return [];
        }

        return array_values(array_unique(array_intersect(array_column($threats, 0), $sensitive)));
    }

    /**
     * Mask the values matched by the given labels' patterns.
     *
     * Runs each label's own regex over the text and replaces what it matches.
     * That keeps the mask aligned with what the detector actually considers
     * sensitive: a label added to redact.labels by a user, with a custom
     * pattern behind it, is redacted on the same terms as a shipped one.
     *
     * Nothing is scanned here that has not already been detected — this runs
     * on at most a 2 KB payload and only when a sensitive label fired.
     *
     * @param  array<int, string>  $sensitiveLabels
     */
    public function redact(string $text, array $sensitiveLabels): string
    {
        if ($sensitiveLabels === [] || $text === '') {
            return $text;
        }

        $mask = (string) config('threat-detection.redact.mask', '[REDACTED]');

        foreach ($this->regexesForLabels($sensitiveLabels) as $regex) {
            $masked = @preg_replace($regex, $mask, $text);

            // preg_replace returns null on failure (bad pattern, backtrack
            // limit). Keeping the unmasked text would defeat the point, so
            // treat a failure as "cannot prove this is clean" and drop it.
            if ($masked === null) {
                return $mask;
            }

            $text = $masked;
        }

        return $text;
    }

    /**
     * Mask credential values that appear in *string* form: a query string in
     * the url column, or a credential embedded inside another field's value
     * (a "next=/login?password=…" redirect target, say).
     *
     * Structured data is handled by redactArray() before it is ever encoded;
     * this is the pass for text that was never an array to begin with.
     *
     * Only the value is replaced — the field name stays, so an operator can
     * still see that a credential was present and where.
     *
     * A listed name also covers a longer name ending in it — `partner_api_key`,
     * `vault_token` — through one optional run of at most 64 of the name's own
     * characters. There is no nested quantifier and no alternation inside a
     * repetition, and the run is bounded because an unbounded one backtracks
     * once per character: a parameter name a million characters long would
     * reach pcre.backtrack_limit. That matters, because redaction fails closed
     * and a regex that gave up would blank the entire row.
     *
     * A name may also sit inside brackets, as a nested query parameter's does.
     * Symfony normalises `user[password]=…` to `user%5Bpassword%5D=…`, and the
     * `B` of `%5B` read as part of a longer name, so the value was kept in
     * cleartext. The lookbehinds are fixed-length and add no repetition.
     */
    public function redactSensitiveFields(string $text): string
    {
        if ($text === '' || !config('threat-detection.redact.enabled', true)) {
            return $text;
        }

        $alternation = $this->sensitiveFieldAlternation();

        if ($alternation === '') {
            return $text;
        }

        $mask = (string) config('threat-detection.redact.mask', '[REDACTED]');

        // password=hunter2 -> password=[REDACTED]
        // The value runs to the next separator; a percent-encoded '&' inside
        // the value is not a separator, which is why '%26' does not end it.
        return $this->replaceOrMask(
            '/(?:(?<=%5B)|(?<![A-Za-z0-9_-]))((?:[A-Za-z0-9_-]{0,64}[-_])?(?:' . $alternation . '))((?:%5D|\])?=)[^&\s"\\\\]*/i',
            fn (array $m): string => $m[1] . $m[2] . $mask,
            $text,
            $mask
        );
    }

    /**
     * Mask the credentials in a URL, including the ones that percent-encoding
     * hides from redactSensitiveFields().
     *
     * `?data={"password":"x"}` arrives as `?data=%7B%22password%22%3A%22x%22%7D`,
     * and `?next=/login?password=x` as `?next=%2Flogin%3Fpassword%3Dx`. Neither
     * has a `password=` in it to find, so both were stored as they came. Each
     * parameter is decoded, searched like any other value, and encoded again only
     * when something was masked, so every other URL is stored exactly as sent.
     *
     * @param  array<int, string>  $sensitiveLabels  see redact()
     * @param  int  $depth  how many documents deep this URL is
     */
    public function redactUrl(string $url, array $sensitiveLabels = [], int $depth = 0): string
    {
        $start = strpos($url, '?');

        if ($start !== false && $depth < self::MAX_NESTED_DOCUMENTS) {
            $pairs = array_map(
                fn (string $pair): string => $this->redactParameter($pair, $sensitiveLabels, $depth),
                explode('&', substr($url, $start + 1))
            );

            $url = substr($url, 0, $start + 1) . implode('&', $pairs);
        }

        return $this->redactSensitiveFields($this->redact($url, $sensitiveLabels));
    }

    /**
     * One `name=value` of a query string, still encoded.
     *
     * @param  array<int, string>  $sensitiveLabels
     */
    private function redactParameter(string $pair, array $sensitiveLabels, int $depth): string
    {
        [$name, $value] = explode('=', $pair, 2) + [1 => ''];

        // No value: the whole query may be a document, `?{"password":"x"}`.
        if ($value === '') {
            return $this->redactEncoded($name, $sensitiveLabels, $depth) . substr($pair, strlen($name));
        }

        $sensitive = $this->sensitiveFieldNames();

        // Every step of `user[password][]`, as redactArray() masks all that is under a listed name.
        foreach ($sensitive === [] ? [] : (preg_split('/[\[\]]+/', urldecode($name), -1, PREG_SPLIT_NO_EMPTY) ?: []) as $step) {
            if ($this->isSensitiveName($this->normaliseFieldName($step), $sensitive)) {
                return $name . '=' . config('threat-detection.redact.mask', '[REDACTED]');
            }
        }

        return $name . '=' . $this->redactEncoded($value, $sensitiveLabels, $depth);
    }

    /**
     * A percent-encoded value, masked in its decoded form. Encoded more than once,
     * it is decoded as often, up to the same depth as a document in a document.
     *
     * @param  array<int, string>  $sensitiveLabels
     */
    private function redactEncoded(string $value, array $sensitiveLabels, int $depth): string
    {
        if ($depth >= self::MAX_NESTED_DOCUMENTS || !str_contains($value, '%')) {
            return $value;
        }

        $plain = urldecode($value);
        $masked = $this->redactText($this->redactUrl($plain, $sensitiveLabels, $depth + 1), false, $depth);

        if ($masked === $plain) {
            $masked = $this->redactEncoded($plain, $sensitiveLabels, $depth + 1);
        }

        if ($masked === $plain) {
            return $value;
        }

        // The mask is left readable: it is there for whoever looks at the row.
        $mask = (string) config('threat-detection.redact.mask', '[REDACTED]');

        return str_replace(rawurlencode($mask), $mask, rawurlencode($masked));
    }

    /**
     * Mask credentials inside a piece of text that is, or contains, a document
     * nobody parsed.
     *
     * redactArray() needs keys, and a body that did not parse has none: an XML
     * login, JSON sent as text/plain and JSON with one stray comma were all
     * stored with the password in them. A parsed body can carry the same thing
     * one level down, as a JSON string (Livewire's snapshot) or a GraphQL query
     * with the arguments written inline.
     *
     * What decodes as JSON is decoded, so names are compared exactly. Anything
     * else is matched by notation: "name": value, name: "value", an XML element,
     * an XML attribute. Text that is cut off counts as a value that runs to the
     * end, because the alternative is keeping the part that was not cut.
     *
     * @param  bool  $unparsed  the text is a whole body, so a bare `name: value` or `name = value`
     *                          line (YAML, INI) is one too. In a field somebody typed into it
     *                          is more likely a sentence, and masking it would only lose evidence.
     */
    private function redactText(string $text, bool $unparsed, int $depth = 0): string
    {
        $names = $this->sensitiveFieldAlternation();

        // A name can be spelled with \u escapes in JSON, which only decoding undoes.
        if ($names === '' || $text === '' || (!str_contains($text, '\u') && preg_match('/' . $names . '/i', $text) === 0)) {
            return $text;
        }

        if ($depth < self::MAX_NESTED_DOCUMENTS && in_array(ltrim($text)[0] ?? '', ['{', '[', '"'], true)) {
            $decoded = json_decode($text, true);

            if (is_array($decoded)) {
                $changed = false;
                $masked = $this->redactArray($decoded, $changed, $depth + 1);

                return $changed ? (string) json_encode($masked, PayloadBuilder::SEGMENT_JSON_FLAGS) : $text;
            }

            if (is_string($decoded)) {
                $masked = $this->redactText($decoded, $unparsed, $depth + 1);

                return $masked !== $decoded ? (string) json_encode($masked, PayloadBuilder::SEGMENT_JSON_FLAGS) : $text;
            }
        }

        $mask = (string) config('threat-detection.redact.mask', '[REDACTED]');
        $text = $this->bounded($text);
        $name = '(?:[A-Za-z0-9_.-]{0,64}[-_.])?(?:' . $names . ')';

        // A quoted value, with its own quotes escaped or not, closed or cut off.
        $quoted = '"(?:[^"\\\\]|\\\\.)*+(?:"|\\\\?\z)'
            . '|\'(?:[^\'\\\\]|\\\\.)*+(?:\'|\\\\?\z)'
            . '|\\\\+["\'](?:(?!\\\\+["\']\s*(?:[,;:)}\]>\/]|\z)).)*+(?:\\\\+["\'])?';
        $nested = '[\[{](?:"(?:[^"\\\\]|\\\\.)*+"|[^"\]}])*+[\]}]?';

        // <password>…</password>, with a namespace, attributes, CDATA or children;
        // up to the next tag when it is never closed.
        $text = $this->replaceOrMask(
            '/<((?:[A-Za-z0-9_.-]{1,64}:)?' . $name . ')((?:\s[^<>]*)?)(?<!\/)>(?:.*?(?=<\/\1\s*>)|\s*<!\[CDATA\[.*?(?:\]\]>|\z)|[^<]*)/is',
            fn (array $m): string => "<{$m[1]}{$m[2]}>{$mask}",
            $text,
            $mask
        );

        // "password": "…", and numbers, arrays and objects under that name.
        $text = $this->replaceOrMask(
            '/(\\\\*["\'])(' . $name . ')\1(\s*+:\s*+)(?:' . $quoted . '|' . $nested . '|[^\s,}\]"\']++)/is',
            fn (array $m): string => $m[1] . $m[2] . $m[1] . $m[3] . $m[1] . $mask . $m[1],
            $text,
            $mask
        );

        // password: "…" (GraphQL, JavaScript), but not the declaration `$password: String!`
        // nor a reference to a variable of the same name, which holds no value.
        $text = $this->replaceOrMask(
            '/(?<![A-Za-z0-9_$"\'\\\\-])(' . $name . ')(\s*+:\s*+)(?:' . $quoted . ($unparsed ? '|(?!\$\1\b)[^\r\n]++' : '') . ')/is',
            fn (array $m): string => $m[1] . $m[2] . $mask,
            $text,
            $mask
        );

        // password="…" (an XML attribute), and `password = …` in a whole body. The
        // quotes are written back so that the name=value pass that follows, which
        // reads up to a space, does not run on into what comes after the attribute.
        return $this->replaceOrMask(
            '/(?<![A-Za-z0-9_-])(' . $name . ')\s*+=\s*+(?:' . $quoted . ($unparsed ? '|[^\s&"\'<>]++' : '') . ')/is',
            fn (array $m): string => $m[1] . '="' . $mask . '"',
            $text,
            $mask
        );
    }

    /**
     * preg_replace_callback that treats failure as "cannot prove this is
     * clean" and masks the whole text, matching redact()'s stance. Returning
     * the original on a backtrack-limit failure would leave exactly the
     * cleartext this exists to remove.
     */
    private function replaceOrMask(string $regex, callable $callback, string $text, string $mask): string
    {
        $result = @preg_replace_callback($regex, $callback, $text);

        return $result === null ? $mask : $result;
    }

    /**
     * The configured sensitive field names, normalised and indexed for O(1)
     * lookup.
     *
     * @return array<string, true>
     */
    private function sensitiveFieldNames(): array
    {
        if (self::$sensitiveFieldNames !== null) {
            return self::$sensitiveFieldNames;
        }

        if (!config('threat-detection.redact.enabled', true)) {
            return self::$sensitiveFieldNames = [];
        }

        $configured = config('threat-detection.redact.fields');
        $fields = is_array($configured) ? $configured : self::DEFAULT_SENSITIVE_FIELDS;

        $names = [];

        foreach ($fields as $field) {
            if (!is_string($field) || trim($field) === '') {
                continue;
            }
            $names[$this->normaliseFieldName($field)] = true;
        }

        return self::$sensitiveFieldNames = $names;
    }

    private function sensitiveFieldAlternation(): string
    {
        if (self::$sensitiveFieldAlternation !== null) {
            return self::$sensitiveFieldAlternation;
        }

        $names = array_keys($this->sensitiveFieldNames());

        // Longest first, so 'password_confirmation' is matched whole rather
        // than as 'password' followed by a stray suffix.
        usort($names, static fn ($a, $b) => strlen($b) <=> strlen($a));

        // Each normalised name is expanded back into the spellings it came
        // from: either separator, and an optional 'x-' prefix, so a query
        // string carrying x-api-key= is masked as readily as api_key=.
        $expanded = array_map(
            static fn (string $name): string => '(?:x[-_])?' . implode(
                '[-_]',
                array_map(static fn (string $part): string => preg_quote($part, '/'), explode('_', $name))
            ),
            $names
        );

        return self::$sensitiveFieldAlternation = implode('|', $expanded);
    }

    /**
     * @param  string[]  $labels
     * @return string[]
     */
    private function regexesForLabels(array $labels): array
    {
        if (self::$labelRegexMap === null) {
            self::$labelRegexMap = [];

            foreach ($this->catalogue->getDefaultThreatPatterns() as $regex => $label) {
                self::$labelRegexMap[$label][] = $regex;
            }

            foreach ($this->catalogue->getValidatedCustomPatterns() as $regex => $spec) {
                self::$labelRegexMap[$spec['label']][] = $regex;
            }
        }

        $out = [];

        foreach ($labels as $label) {
            foreach (self::$labelRegexMap[$label] ?? [] as $regex) {
                $out[] = $regex;
            }
        }

        return $out;
    }

    /**
     * Replace the value of any key whose name is configured as sensitive, at
     * any depth and whatever its type.
     *
     * Key comparison is exact against a normalised name, so nothing is matched
     * by accident: 'password' does not match 'password_hint' unless that name
     * is listed too. Normalisation folds case, treats '-' and '_' as the same
     * separator and ignores a leading 'x-', which is what makes the header
     * spellings ('X-Api-Key', 'x-auth-token') resolve to the same entry as the
     * body spellings ('api_key', 'auth_token').
     *
     * A string value is also searched for a document of its own: see redactText().
     *
     * @param  array<mixed>  $data
     * @param  bool|null  $changed  set to true when anything was actually masked
     * @param  int  $depth  how many documents deep this array is, not how many arrays
     * @return array<mixed>
     */
    private function redactArray(array $data, ?bool &$changed = null, int $depth = 0): array
    {
        $changed ??= false;
        $sensitive = $this->sensitiveFieldNames();

        if ($sensitive === []) {
            return $data;
        }

        $mask = (string) config('threat-detection.redact.mask', '[REDACTED]');
        $out = [];

        foreach ($data as $key => $value) {
            if ($this->isSensitiveName($this->normaliseFieldName((string) $key), $sensitive)) {
                $out[$key] = $mask;
                $changed = true;

                continue;
            }

            // JSON sent under a form's content type arrives as the name of a field.
            if (is_string($key) && ($name = $this->redactText($key, false, $depth)) !== $key) {
                $key = $name;
                $changed = true;
            }

            if (is_string($value)) {
                $out[$key] = $this->redactText($value, false, $depth);

                // A URL in a value (a Referer, a redirect target), or a value encoded
                // once more than the request was, hides them by encoding.
                if ($out[$key] === $value && str_contains($value, '%')) {
                    $out[$key] = $this->redactUrl($value, [], $depth + 1);
                    $out[$key] = $out[$key] === $value ? $this->redactEncoded($value, [], $depth + 1) : $out[$key];
                }

                $changed = $changed || $out[$key] !== $value;

                continue;
            }

            $out[$key] = is_array($value) ? $this->redactArray($value, $changed, $depth) : $value;
        }

        return $out;
    }

    /**
     * A listed name, or a longer one ending in `_<listed>`.
     *
     * Exact matching let a credential through under any prefix: `api_key` was
     * masked and `partner_api_key` — `X-Partner-Api-Key` as a header — was
     * not, nor `vault_token`, `webhook_secret` or `proxy_authorization`. A
     * name that only *starts* with a listed word, such as `password_hint`,
     * is still not a match.
     *
     * A key can also be a path to a field, `form.password` or `user[password]`,
     * as Livewire sends its updates. The last step of it is the field.
     *
     * @param  array<string, true>  $sensitive
     */
    private function isSensitiveName(string $name, array $sensitive): bool
    {
        if (isset($sensitive[$name])) {
            return true;
        }

        if (preg_match('/[.\[]([^.\[\]]+)\]?$/', $name, $m) === 1 && $this->isSensitiveName($this->normaliseFieldName($m[1]), $sensitive)) {
            return true;
        }

        foreach ($sensitive as $listed => $unused) {
            if (str_ends_with($name, '_' . $listed)) {
                return true;
            }
        }

        return false;
    }

    private function normaliseFieldName(string $name): string
    {
        $name = strtolower(trim($name));
        $name = (string) preg_replace('/^x[-_]/', '', $name);

        return str_replace('-', '_', $name);
    }

    /**
     * A value off the wire, made safe to store and to read later.
     *
     * Two separate problems, both in fields this package stores as sent:
     *
     * **Bytes that are not UTF-8.** A strict MySQL connection — Laravel's
     * default — and PostgreSQL both reject them for a text column, and every
     * detection in a request is written in one batched INSERT. So a single
     * \xFF in the User-Agent failed the whole statement, and the attack in the
     * same request was never logged: a one-byte bypass, invisible on the
     * SQLite the test suite ran on. They are replaced, not dropped, so the
     * row still shows that something was there.
     *
     * **Control characters.** The row is read later by a human — in a
     * terminal, a log tail, a pager — and an escape sequence stored raw can
     * repaint what they see (the class behind CVE-2025-55193). C0 controls,
     * DEL and the C1 range, which some terminals honour as escape
     * introducers, become visible `\xNN` / `\uNNNN` text. Tab is left alone.
     *
     * **Bidirectional overrides.** U+202A–202E and U+2066–2069 reorder how
     * the text around them is displayed — the "Trojan Source" class — so a
     * stored URL could read differently from what it is. They get the same
     * visible `\uNNNN` treatment. Right-to-left *letters* are untouched; only
     * the invisible controls that force an order are.
     *
     * Everything else is untouched, so ordinary traffic is stored exactly as
     * before.
     */
    public function storable(string $value): string
    {
        if (!mb_check_encoding($value, 'UTF-8')) {
            $value = mb_scrub($value, 'UTF-8');
        }

        return preg_replace_callback(
            '/[\x00-\x08\x0A-\x1F\x7F]|\xC2[\x80-\x9F]|\xE2\x80[\xAA-\xAE]|\xE2\x81[\xA6-\xA9]/',
            fn (array $m) => strlen($m[0]) === 1
                ? sprintf('\x%02X', ord($m[0]))
                : sprintf('\u%04X', mb_ord($m[0], 'UTF-8')),
            $value
        ) ?? $value;
    }

    /**
     * The stored copy of a value, cut on a character boundary and marked when
     * cut. Detection has already read the whole value; only what is written
     * is bounded.
     */
    public function bounded(string $value): string
    {
        if (strlen($value) <= self::MAX_STORED_BYTES) {
            return $value;
        }

        return mb_strcut($value, 0, self::MAX_STORED_BYTES, 'UTF-8') . self::TRUNCATION_MARK;
    }

    /**
     * Build sanitized payload string from pre-built segments.
     * Reuses segments to avoid duplicate json_encode calls.
     *
     * 'path' and 'raw' are scanned but not logged here: the path is already in
     * the url column, and raw is the same bytes as query/body before decoding.
     *
     * @param  array<string, string>  $segments
     * @param  array<string, array<mixed>>  $structured
     * @param  array<int, string>  $also  further segments to include ('cookies', 'referer').
     *                                    Left out unless something matched in them: they hold
     *                                    values nobody typed, and a stored copy of every
     *                                    request's cookies is a store of identifiers.
     */
    public function storablePayload(array $segments, array $structured, array $also = []): string
    {
        $data = [];
        $included = ['query' => 'QUERY', 'body' => 'BODY', 'headers' => 'HEADERS'];

        foreach (['cookies' => 'COOKIES', 'referer' => 'REFERER'] as $segment => $label) {
            if (in_array($segment, $also, true)) {
                $included[$segment] = $label;
            }
        }

        foreach ($included as $segment => $label) {
            if (empty($segments[$segment])) {
                continue;
            }

            // Encode a masked copy of the structured data rather than the
            // segment the detector scanned. Detection has already run against
            // the unmasked version, so nothing is lost by storing less.
            //
            // Re-encoding is skipped when nothing was masked: most requests
            // carry no credential field at all.
            $rendered = false;

            if (isset($structured[$segment])) {
                $values = $structured[$segment];
                $changed = false;

                // A body that was not parsed is here as one piece of text under this name.
                if ($segment === 'body' && array_keys($values) === ['raw'] && is_string($values['raw'])) {
                    $text = $this->redactText($values['raw'], true);
                    $changed = $text !== $values['raw'];
                    $values = ['raw' => $text];
                }

                $masked = $this->redactArray($values, $changed);

                if ($changed) {
                    $rendered = json_encode($masked, PayloadBuilder::SEGMENT_JSON_FLAGS);
                }
            }

            // json_encode can still fail on input no flag can rescue; fall back
            // to the already-built segment rather than dropping the entry.
            $data[] = $label . ': ' . ($rendered !== false ? $rendered : $segments[$segment]);
        }

        return implode("\n", $data);
    }

    /** Drop what was built for this process, so changed config takes effect. */
    public static function flushCaches(): void
    {
        self::$sensitiveFieldAlternation = null;
        self::$sensitiveFieldNames = null;
        self::$labelRegexMap = null;
    }
}
