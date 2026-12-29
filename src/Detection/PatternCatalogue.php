<?php

namespace Dhanush167\ThreatDetection\Detection;

use Dhanush167\ThreatDetection\Rules\RuleCache;
use Dhanush167\ThreatDetection\Rules\RuleLoader;
use Dhanush167\ThreatDetection\Rules\RuleSet;
use Dhanush167\ThreatDetection\Services\RegionalPacks;
use Dhanush167\ThreatDetection\Support\LogsQuietly;

/**
 * What this package looks for.
 *
 * The built-in patterns, the operator's own (validated once), the evasion
 * patterns, how severe each label is, and which keywords a payload must contain
 * before a category's regexes are worth running. Everything here is derived
 * from config and static tables, and cached for the life of the process;
 * flushCaches() drops it.
 */
class PatternCatalogue
{
    use LogsQuietly;

    /**
     * Patterns matched before normalization — detect evasion attempts themselves.
     *
     * @var ?array<string, string>
     */
    private static ?array $evasionPatterns = null;

    /**
     * Category keyword pre-checks. Each category has cheap str_contains keywords.
     * If none of a category's keywords appear, all regex patterns in that category are skipped.
     * This turns 175 regex evaluations into ~10-30 for typical requests.
     *
     * @var array<string, array<int, string>>
     */
    private static array $categoryKeywords = [
        'sql' => ['select', 'union', 'insert', 'update', 'delete', 'drop', 'alter', 'create', 'truncate',
            'exec', 'having', 'order by', 'char(', 'concat(', 'unhex', 'load_file', 'outfile',
            'information_schema', 'pg_catalog', 'sysobjects', '0x', 'benchmark', 'sleep', 'waitfor', 'dbms_'],
        'xss' => ['<script', 'javascript:', 'onerror', 'onload', 'onfocus', 'onclick', 'onmouse',
            '<img', '<svg', '<iframe', '<embed', '<object', '<body', '<video', '<audio', '<details',
            'alert(', 'confirm(', 'prompt(', 'document.', 'innerhtml', 'outerhtml', 'eval(',
            'expression(', 'setinterval', 'settimeout', 'function(', '<marquee', 'style=',
            'fromcharcode', 'decodeuri', 'atob(', '%3cscript'],
        'rce' => ['system(', 'shell_exec', 'passthru', 'proc_open', 'popen(', 'base64_decode',
            'include(', 'require(', 'assert(', 'create_function', 'preg_replace', 'php_uname',
            'get_current_user', 'allow_url_include', '<?php', '/bin/', 'chmod', 'phpinfo',
            // A superglobal called as a function: $_GET['f']($_GET['a']).
            '$_get[', '$_post[', '$_request[', '$_cookie[', '$_server[',
            'c99', 'r57', 'b374k', 'wso', 'c100', 'filesman'],
        'path' => ['../', '..\\', '/etc/', 'passwd', 'win.ini', 'file://', 'php://', 'zip://',
            'data://', 'glob://', 'phar://', 'expect://', 'input://',
            // Sensitive-file labels map here; without these keywords a probe of
            // /.env or /.git/config activated no category and never ran.
            '.env', '.git', '.ssh', '.aws', 'composer.', 'package.json', 'package-lock',
            'web.config', '.htaccess', 'config.json', 'config.php', 'phpinfo'],
        // Boolean-logic and error-based SQL injection, which need none of the
        // words in 'sql' above: "' or '1'='1" and "admin'--" contain no keyword.
        // The words here are what such a payload is made of, so a clean
        // request still activates nothing.
        'sqlbool' => [' or ', ' and ', "'or", '"or', "'and", '"and', '||', '&&', '--', "'#", '"#',
            'extractvalue', 'updatexml', 'xmltype', 'gtid_subset', 'name_const', 'drithsx', 'utl_inaddr'],
        'ssrf' => ['localhost', '127.0.0.1', '0.0.0.0', '::1', '169.254.', 'metadata.google',
            '10.', '172.', '192.168.', '0x7f', '2130706433', 'xip.io', 'nip.io', 'sslip.io',
            '017700000001'],
        'cmd' => ['|', ';', '&&', '||', '`', '$(', 'curl ', 'wget ', 'nc ', 'cmd', 'powershell',
            'wscript', 'cscript', 'net user', 'net localgroup', 'chmod', '/dev/tcp', 'bash -i'],
        'injection' => ['jndi:', '<!entity', '<!doctype', 'class.module', '__proto__',
            'constructor', '#exec', '#include', 'ldap', 'xpath', 'contains(', 'substring(',
            'normalize-space(', '(|', '(&', '[@', '$ne', '$gt', '$regex', '$where'],
        'ssti' => ['{{', '{%', '<%', '${', '#set'],
        'token' => ['eyj', 'csrf', 'bearer', 'password', 'api_key', 'api-key', 'access_token',
            'session_id', 'session-id', 'phpsessid', 'xdebug'],
        'scanner' => ['nmap', 'sqlmap', 'nikto', 'acunetix', 'wpscan', 'dirbuster', 'fimap',
            'masscan', 'zmap', 'python-requests', 'go-http-client'],
        'deser' => ['o:', 'ro0ab', 'aced0005', 'ysoserial'],
        'cve' => ['() {', '(){', 'class.module', 'phpunit', 'actuator', '#post_render', '#lazy_builder', '#pre_render'],
        'redirect' => ['redirect=', 'redirect":', 'url=http', 'url":"http', 'next=http', 'next":"http',
            'return=http', 'goto=http', 'dest=http'],
        'misc' => ['coinhive', 'cryptonight', 'monero', '--inspect', 'xdebug', 'trace_id',
            'graphql', '__schema', '__type', 'swagger', 'api-docs', 'transfer-encoding'],
        'endpoint' => ['/admin', '/internal', '/legacy', '/backup', '/test', '/debug',
            '/console', '/user', '/users', '/v1/', '/v2/', '/v3/', 'limit='],
        // Field-name words that accompany real PII. Deliberately narrow: one
        // keyword activates the whole category, and the category contains bare
        // digit-run patterns, so a loose word here (a plain 'pan', which is a
        // substring of "company", "expand", "japan") would put every order id
        // and epoch timestamp back in front of them.
        'pii' => ['aadhaar', 'aadhar', 'uidai', 'ifsc', 'account', 'acct', 'bank',
            'mobile', 'phone', 'msisdn', 'beneficiary', 'kyc',
            '"pan"', 'pan_', 'pan-', 'pancard', 'pan card'],
    ];

    /**
     * @var ?array<string, string> string> Direct label → category map (built once from pattern list)
     */
    private static ?array $labelCategoryMap = null;

    /** @var bool|null Whether any pattern in play is format-shaped (unmapped label) */
    private static ?bool $hasAlwaysRunPatterns = null;

    /**
     * @var array<string, string>
     */
    private static array $threatLevelCache = [];

    /**
     * threat_levels with every keyword lowercased once, and the configuration it
     * was made from, so a change to the configuration is noticed.
     *
     * @var array{0: mixed, 1: array<string, array<int, string>>}|null
     */
    private static ?array $levelKeywords = null;

    /**
     * @var ?array<string, string>
     */
    private static ?array $defaultPatterns = null;

    /**
     * @var ?array<string, array{label: string, level: ?string, contexts: ?array<int, string>, validator: ?string}>
     */
    private static ?array $validatedCustomPatterns = null;

    private static ?RuleSet $ruleSet = null;

    /** @var array<int, array<string, mixed>>|null */
    private static ?array $builtinDefinitions = null;

    /**
     * Segment names a custom pattern's 'contexts' list may name. 'raw' is not
     * offered: only the built-in evasion patterns scan that segment.
     */
    public const PATTERN_CONTEXTS = ['path', 'query', 'body', 'headers', 'cookies', 'referer'];

    /**
     * @return array<string, string>
     */
    public function getEvasionPatterns(): array
    {
        if (self::$evasionPatterns !== null) {
            return self::$evasionPatterns;
        }

        return self::$evasionPatterns = [
            '/\w+\/\*[^*]*\*\/\w+/' => 'SQL Comment Evasion',
            '/%25[0-9a-fA-F]{2}/i' => 'Double URL Encoding',
            '/&#x?[0-9a-fA-F]+;/i' => 'HTML Entity Encoding Evasion',
            // ASCII only. JSON writes every accented letter and "£" this way
            // (\u00e9, \u00a3), and hides nothing by it: there is no attack to
            // spell with characters above 7F.
            '/\\\\u00[0-7][0-9a-fA-F]/i' => 'Unicode Escape Evasion',
            '/%u[0-9a-fA-F]{4}/i' => 'IIS Unicode Encoding Evasion',

            // Overlong UTF-8: %c0%af is "/" to a lenient decoder and nothing to
            // a filter that looks for "/". Only ever sent to get past one.
            '/%c[01]%(?:af|ae|9c|1c|80)|%e0%80%(?:af|ae)|%f0%80%80%(?:af|ae)/i' => 'Overlong UTF-8 Encoding',

            // CRLF / HTTP Header Injection (CRS 921, CWE-113) — must run on raw payload
            '/%0[dD]%0[aA]/' => 'CRLF Injection',
            '/%0[aA]/' => 'LF Injection',

            // Null Byte Injection (CWE-626) — must run on raw before URL decode
            '/%00/' => 'Null Byte Injection',
        ];
    }

    /**
     * The id of an encoding-evasion rule, by label. They are patterns of their
     * own (run on the raw request as well as the decoded one), so they carry
     * ids in a block of their own.
     *
     * @var array<string, int>
     */
    private const EVASION_IDS = [
        'SQL Comment Evasion' => 900001,
        'Double URL Encoding' => 900002,
        'HTML Entity Encoding Evasion' => 900003,
        'Unicode Escape Evasion' => 900004,
        'IIS Unicode Encoding Evasion' => 900005,
        'Overlong UTF-8 Encoding' => 900006,
        'CRLF Injection' => 900007,
        'LF Injection' => 900008,
        'Null Byte Injection' => 900009,
    ];

    /**
     * Every encoding-evasion rule: label => id.
     *
     * @return array<string, int>
     */
    public static function evasionRuleIds(): array
    {
        return self::EVASION_IDS;
    }

    public function evasionRuleId(string $label): ?int
    {
        return self::EVASION_IDS[$label] ?? null;
    }

    /**
     * Quick pre-screen: does the payload contain any substring that a
     * keyword-based pattern could key off? A miss lets the caller skip the
     * keyword-mapped patterns; it does NOT skip format-shaped ones.
     *
     * Uses keyword-based checks (not structural chars like quotes/brackets)
     * to avoid false triggers on JSON payloads. Note that the list is
     * deliberately fail-open and includes single characters ('@', '%', '(',
     * '$'), so any body carrying an email address or a percent-encoded value
     * passes it — treat it as a cheap filter, not a tight one.
     */
    public function hasSuspiciousCharacters(string $payload): bool
    {
        // Attack-indicative keywords and character sequences.
        // Excludes structural JSON chars (", {, }, [, ], :) which cause
        // false triggers on every JSON API request.
        static $suspects = [
            "'", '<', '>', '..', '0x', '|', ';', '`', '#', '(', '$',
            // Plain-word boolean injection ("1 or 2=2") has no quote or
            // bracket to give it away.
            ' or ', ' and ', '--',
            'select', 'union', 'script', 'alert', 'eval', 'exec',
            'system', 'cmd', 'powershell', 'drop', 'insert', 'delete',
            'passwd', 'etc/', 'localhost', '127.0', '0.0.0.0', 'proto', 'jndi',
            'onload', 'onerror', '__proto__', 'document.', 'javascript:',
            'base64', '../', 'chmod', 'wget', 'curl ', '/bin/',
            'class.module', 'actuator', '%00', '%0d', '%0a', '%25', '%u',
            '%', '\\',
            'char(', 'phar:', 'expect:', 'input:', '172.', '192.168',
            // Stream wrappers, which read a file without a "../" or a bracket.
            'php://', 'zip://', 'glob://', 'file://', 'data:',
            'redirect=', 'url=http', 'next=http', 'goto=http',
            'phpunit', '#post_render', '#pre_render', 'order by', '{{', '{%', '<%',
            'ro0ab', 'aced0005', '__schema', '__type', 'wscript',
            'net user', 'net localgroup', '@', 'contains(', 'substring(',
            '2130706433', 'redirect":', 'url":"http', 'next":"http',
            'filesman', 'c99', 'r57', 'b374k',
            // PII field-name words, mirroring the 'pii' category. Without these
            // a clean body such as {"aadhaar":"..."} carries no suspect
            // substring at all and never reaches the regex stage.
            'aadhaar', 'aadhar', 'uidai', 'ifsc', 'account', 'acct', 'bank',
            'mobile', 'msisdn', 'beneficiary', 'kyc', '"pan"', 'pan_', 'pancard',
            // Cloud-metadata and DNS-rebinding hosts. The 'ssrf' category has
            // always listed these, but the pre-screen did not, so a body like
            // {"callback":"http://169.254.169.254/..."} was dropped before the
            // category check ever ran. Only field names containing 'url'/
            // 'redirect'/'next' happened to get through.
            '169.254', 'metadata.google', 'xip.io', 'nip.io', 'sslip.io', '::1',
        ];

        $lower = strtolower($payload);
        foreach ($suspects as $s) {
            if (str_contains($lower, $s)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Determine which pattern categories are relevant for a given payload.
     * Returns a set of category keys whose keywords were found.
     *
     * Checked against two views of the payload: as normalized, and with all
     * whitespace removed. Stripping a SQL comment leaves a space behind —
     * "\x73ystem/​*​*​/(" normalizes to "system (" — and a keyword written
     * without one ("system(") then failed to match, so the whole 'rce'
     * category was skipped and the pattern that would have caught it never
     * ran. The space is deliberate and cannot simply be dropped: removing it
     * would fuse "UNION/​*​*​/SELECT" into "UNIONSELECT".
     *
     * Widening the category set only ever enables more patterns to run; each
     * still has to match on its own, so this cannot introduce a false
     * positive. Keywords that contain a space of their own ("order by",
     * "net user") still match through the first view.
     *
     * @return array<string, true>
     */
    public function getRelevantCategories(string $payload): array
    {
        $lower = strtolower($payload);
        // str_replace, not preg_replace: normalizeForDetection() has already
        // collapsed every run of whitespace to a single space, so there is
        // nothing left for a regex to do that a literal replace cannot.
        $collapsed = str_replace(' ', '', $lower);

        $relevant = [];

        foreach (self::$categoryKeywords as $category => $keywords) {
            foreach ($keywords as $keyword) {
                if (str_contains($lower, $keyword) || str_contains($collapsed, $keyword)) {
                    $relevant[$category] = true;
                    break; // One keyword match activates the whole category
                }
            }
        }

        return $relevant;
    }

    /**
     * Check if a pattern's label belongs to a relevant category.
     *
     * Uses direct full-label lookup. A label that is not in the map is
     * "format-shaped" rather than keyword-shaped — a card number, an Aadhaar
     * number or a user-defined reference code contains no attack keyword by
     * definition, so no keyword pre-check can decide whether to run it. Those
     * always run. Short-circuiting on an empty category set here would skip
     * them too, which silently disabled every user-defined custom pattern.
     *
     * @param  array<string, true>  $relevantCategories
     */
    public function isPatternRelevant(string $label, array $relevantCategories): bool
    {
        $this->primeLabelCategoryMap();

        // Direct lookup — O(1), no ambiguity
        if (isset(self::$labelCategoryMap[$label])) {
            return isset($relevantCategories[self::$labelCategoryMap[$label]]);
        }

        // Unknown (format-shaped) pattern — always run it
        return true;
    }

    private function primeLabelCategoryMap(): void
    {
        if (self::$labelCategoryMap === null) {
            // Direct full-label → category mapping. No substring ambiguity.
            self::$labelCategoryMap = [
                // SQL
                'SQL Injection UNION' => 'sql', 'SQL SELECT Query' => 'sql',
                'SQL Boolean Check' => 'sql', 'SQL exec()' => 'sql',
                'SQL Metadata Probe' => 'sql', 'SQL Injection CHAR Encoding' => 'sql',
                'SQL DDL Injection' => 'sql', 'SQL DML Injection' => 'sql',
                'SQL File Write' => 'sql', 'SQL File Read' => 'sql',
                'SQL ORDER BY Enumeration' => 'sql', 'SQL HAVING Injection' => 'sql',
                'SQL Hex Encoded String' => 'sql', 'SQL UNHEX Function' => 'sql',
                'SQLi Variant' => 'sql', 'SQL Time-based Blind' => 'sql',
                'SQL Benchmark Attack' => 'sql', 'SQL Sleep Attack' => 'sql',
                'SQL Concat Function' => 'sql', 'SQL Delay Function' => 'sql',
                'SQLi Tautology' => 'sqlbool', 'SQLi Comment Terminator' => 'sqlbool',
                'SQLi Error-based' => 'sqlbool',
                // XSS
                'XSS Script Tag' => 'xss', 'Inline JS Event Handler' => 'xss',
                'JavaScript URI' => 'xss', 'XSS DOM Access' => 'xss',
                'XSS Dialog Function' => 'xss', 'eval() Usage' => 'xss',
                'DOM HTML Injection' => 'xss', 'XSS SVG Event Handler' => 'xss',
                'XSS HTML Event Handler' => 'xss', 'XSS CSS Expression' => 'xss',
                'Encoded XSS Detected' => 'xss', 'JS Redirect' => 'xss',
                'Obfuscated JS' => 'xss', 'Iframe Injection' => 'xss',
                'Embed Tag Injection' => 'xss', 'Object Tag Injection' => 'xss',
                'OnFocus Event Handler' => 'xss', 'OnError Event Handler' => 'xss',
                // RCE / PHP
                'RCE base64 Decode' => 'rce', 'RCE Shell Function' => 'rce',
                'RCE Variable Execution' => 'rce', 'File Inclusion' => 'rce',
                'PHP assert() Execution' => 'rce', 'PHP create_function() Execution' => 'rce',
                'PHP preg_replace /e Execution' => 'rce', 'PHP System Info Disclosure' => 'rce',
                'PHP User Info Disclosure' => 'rce', 'PHP Remote Include Toggle' => 'rce',
                'Raw PHP Code Detected' => 'rce', 'PHPInfo Function Call' => 'rce',
                'Web Shell Signature' => 'rce', 'File Manager Shell' => 'rce',
                'Encoded Eval Execution' => 'rce', 'RCE Command Substitution' => 'cmd',
                'RCE Chained Command' => 'cmd',
                'Reverse Shell Attempt' => 'cmd',
                'Netcat Reverse Shell' => 'cmd',
                // Path
                'Directory Traversal' => 'path', 'LFI Protocol Usage' => 'path',
                'Sensitive File Access' => 'path', 'PHP Stream Wrapper Abuse' => 'path',
                // SSRF
                'Localhost SSRF' => 'ssrf', 'AWS Metadata SSRF' => 'ssrf',
                'GCP Metadata SSRF' => 'ssrf', 'Private IP Access' => 'ssrf',
                'SSRF Hex Encoded Localhost' => 'ssrf', 'SSRF Decimal Encoded Localhost' => 'ssrf',
                'SSRF DNS Rebinding Service' => 'ssrf', 'Cloud Metadata Access' => 'ssrf',
                // Command
                'Command Chain Injection' => 'cmd', 'Command Downloader' => 'cmd',
                'Windows CMD Execution' => 'cmd', 'PowerShell Execution' => 'cmd',
                'Windows Script Host' => 'cmd', 'Windows Net Command' => 'cmd',
                'Shellshock CVE-2014-6271' => 'cve', 'Dangerous Permission Change' => 'cmd',
                'Shell Execution Attempt' => 'cmd', 'Netcat Usage' => 'cmd',
                // Injection
                'LDAP Injection' => 'injection', 'LDAP OR Injection' => 'injection',
                'XPath Attribute Injection' => 'injection', 'XPath Function Injection' => 'injection',
                'Prototype Pollution' => 'injection', 'Prototype Chain Access' => 'injection',
                'SSI Injection' => 'injection', 'XXE Entity Declaration' => 'injection',
                'XXE DOCTYPE Attack' => 'injection', 'Log4j/Log4Shell Attack' => 'injection',
                'JNDI Injection Attempt' => 'injection',
                'HTTP Request Smuggling CL+TE' => 'misc',
                // CVE
                'Spring4Shell CVE-2022-22965' => 'cve',
                'PHPUnit RCE Probe CVE-2017-9841' => 'cve',
                'Spring Boot Actuator Probe' => 'cve',
                'Drupalgeddon Render Injection' => 'cve',
                // SSTI
                'SSTI Mathematical Probe' => 'ssti', 'SSTI Config Access' => 'ssti',
                'SSTI Jinja2 Import' => 'ssti', 'SSTI Velocity Template' => 'ssti',
                'Blade/Liquid Template Injection' => 'ssti',
                'JSP/ASP Template Injection' => 'ssti', 'Expression Language Injection' => 'ssti',
                // Token
                'JWT Token Found' => 'token', 'CSRF Token Reference' => 'token',
                'Password Exposure' => 'token', 'API Key Exposure' => 'token',
                'Access Token Leak' => 'token', 'Session ID Leak' => 'token',
                'Bearer Token Detected' => 'token',
                'PHP Session Exposure' => 'token',
                'XDebug Session' => 'token', 'Trace ID Exposure' => 'misc',
                // Regional PII keys off 'pii', not 'token'. The old mapping was
                // the bug — 'token' keywords are credential words (bearer, csrf,
                // api_key) that a bare Aadhaar or account number never contains,
                // so these patterns almost never ran. They stay gated rather
                // than always-run because the loose ones are bare digit runs:
                // ungated, "Bank Account Number Detected" (9-18 digits, high
                // severity, no checksum) fires on every timestamp and order id.
                'Aadhaar Number Detected' => 'pii', 'PAN Number Detected' => 'pii',
                'Bank Account Number Detected' => 'pii', 'IFSC Code Detected' => 'pii',
                'Mobile Number Detected' => 'pii',
                // Scanner
                'Scanner Tool Detected' => 'scanner', 'Security Scanner Detected' => 'scanner',
                'Port Scanner' => 'scanner', 'Scripted Request' => 'scanner',
                // Deserialization
                'PHP Object Deserialization' => 'deser', 'Java Deserialization' => 'deser',
                'Java Serialization Magic Bytes' => 'deser',
                // Redirect
                'Open Redirect' => 'redirect',
                // NoSQL — keywords ($ne, $gt, $regex, $where) live in the 'injection' category
                'NoSQL $ne Injection' => 'injection', 'NoSQL $gt Injection' => 'injection',
                'NoSQL Regex Injection' => 'injection', 'NoSQL $where Injection' => 'injection',
                // GraphQL / Misc
                'GraphQL Introspection' => 'misc', 'GraphQL Type Introspection' => 'misc',
                'GraphQL Query Detected' => 'misc',
                'Crypto Mining Script' => 'misc', 'Node.js Debug Mode' => 'misc',
                // Sensitive files (custom)
                'Sensitive Config File Access' => 'path', 'Environment File Access' => 'path',
                'Composer File Access' => 'path', 'Package File Access' => 'path',
                'Git Directory Access Attempt' => 'path', 'SSH Directory Access Attempt' => 'path',
                'AWS Credentials Access' => 'path', 'Server Config Access' => 'path',
                // Endpoint probes (custom) — these are path-shaped, so they key
                // off the 'endpoint' category, not 'cve'. Mapping them to 'cve'
                // gated them behind keywords ('phpunit', 'actuator', '(){') that
                // a probe of /admin or /debug never contains.
                'Admin Path Access Attempt' => 'endpoint', 'Internal Endpoint Probe' => 'endpoint',
                'Legacy System Access' => 'endpoint', 'Backup Directory Probe' => 'endpoint',
                'Test Endpoint Probe' => 'endpoint', 'Debug Endpoint Probe' => 'endpoint',
                'Console Access Attempt' => 'endpoint',
                // API
                'API User Enumeration' => 'endpoint', 'API High Limit Request' => 'endpoint',
                'User Deletion Attempt' => 'endpoint', 'Admin ID Enumeration' => 'endpoint',
                // Command-line downloaders (custom)
                'Command Line Tool (curl)' => 'cmd', 'Command Line Tool (wget)' => 'cmd',
            ];
        }
    }

    /**
     * The category each known label belongs to: the key into categoryKeywords()
     * that decides whether its regex is worth running for a given payload.
     *
     * @return array<string, string>
     */
    public function labelCategories(): array
    {
        $this->primeLabelCategoryMap();

        $categories = self::$labelCategoryMap ?? [];

        foreach ($this->rules()->all() as $rule) {
            if ($rule->category !== null) {
                $categories[$rule->name] = $rule->category;
            }
        }

        return $categories;
    }

    /**
     * The words a payload must contain before a category's patterns are run.
     * Compared against the lowercased payload, so they are lowercase.
     *
     * @return array<string, array<int, string>>
     */
    public function categoryKeywords(): array
    {
        return self::$categoryKeywords;
    }

    /**
     * Whether any active pattern has an unmapped (format-shaped) label. When
     * none do, a segment that fails the keyword pre-screen can be skipped
     * outright, preserving the original fast path.
     */
    public function hasAlwaysRunPatterns(): bool
    {
        if (self::$hasAlwaysRunPatterns !== null) {
            return self::$hasAlwaysRunPatterns;
        }

        foreach ($this->rules()->active() as $rule) {
            if ($rule->category === null) {
                return self::$hasAlwaysRunPatterns = true;
            }
        }

        return self::$hasAlwaysRunPatterns = false;
    }

    public function getThreatLevelByType(string $label): string
    {
        return self::$threatLevelCache[$label] ??= $this->levelFromKeywords($label) ?? 'low';
    }

    /**
     * The built-in patterns, regex => label.
     *
     * A view over the built-in rules (resources/rules/builtin.php), kept for
     * the code and tests that ask for patterns rather than rules. Every
     * built-in rule is here, enabled or not: redaction wants every pattern that
     * could have matched, whether or not it is switched off for scanning.
     *
     * @return array<string, string>
     */
    public function getDefaultThreatPatterns(): array
    {
        if (self::$defaultPatterns !== null) {
            return self::$defaultPatterns;
        }

        $patterns = [];

        foreach (self::builtinDefinitions() as $definition) {
            $patterns[$definition['pattern']] = $definition['name'];
        }

        return self::$defaultPatterns = $patterns;
    }

    /**
     * The built-in rule definitions, exactly as the file has them.
     *
     * Needs nothing from the application (no config, no container), so it can
     * be read from a test's data provider or a build script. Everything that
     * depends on configuration (severity overrides, switched-off rules) is
     * applied by RuleLoader on top.
     *
     * @return array<int, array{id: int, name: string, pattern: string, severity: string, paranoia: int, category: string}>
     */
    public static function builtinDefinitions(): array
    {
        /** @var array<int, array{id: int, name: string, pattern: string, severity: string, paranoia: int, category: string}> $definitions */
        $definitions = self::$builtinDefinitions ??= require __DIR__ . '/../../resources/rules/builtin.php';

        return $definitions;
    }

    /**
     * Every rule, in the order they are tried: the built-in ones, then the
     * application's rule files, then custom_patterns.
     */
    public function rules(): RuleSet
    {
        return self::$ruleSet ??= (new RuleCache)->load(fn (): RuleSet => (new RuleLoader($this))->load());
    }

    /**
     * The severity the threat_levels keywords give a label, or null when none
     * of them is in it.
     */
    public function levelFromKeywords(string $label): ?string
    {
        $labelLower = strtolower($label);
        $configured = config('threat-detection.threat_levels', []);

        if (self::$levelKeywords === null || self::$levelKeywords[0] !== $configured) {
            $lowered = [];

            foreach ((array) $configured as $level => $keywords) {
                $lowered[(string) $level] = array_map(static fn ($keyword): string => strtolower((string) $keyword), (array) $keywords);
            }

            self::$levelKeywords = [$configured, $lowered];
        }

        foreach (self::$levelKeywords[1] as $level => $keywords) {
            foreach ($keywords as $keyword) {
                if (str_contains($labelLower, $keyword)) {
                    return $level;
                }
            }
        }

        return null;
    }

    /**
     * The category a label had before rules carried their own: the gate for a
     * rule written in the older `regex => label` form.
     */
    public function legacyCategoryFor(string $label): ?string
    {
        $this->primeLabelCategoryMap();

        return self::$labelCategoryMap[$label] ?? null;
    }

    /**
     * The configured custom patterns, plus the prompt-injection pack when it
     * is turned on.
     *
     * The pack rides on custom_patterns rather than getting a loader of its
     * own: that reuses the regex validation, the label/level/contexts shape
     * and the per-process memoisation already built here, and it means an
     * operator can override or delete any pack entry using a mechanism they
     * already know.
     *
     * Union, not array_merge — `+` keeps the LEFT side on a key collision, so
     * an operator's own entry for the same regex wins over the pack's.
     *
     * @return array<string, mixed>
     */
    public function customPatternSource(): array
    {
        // `+` keeps the left side on a key collision, so an operator's own entry
        // for a regex wins over a pack's.
        $patterns = (array) config('threat-detection.custom_patterns', []) + RegionalPacks::patterns();

        if (!config('threat-detection.llm_log_safety.detect_injection', false)) {
            return $patterns;
        }

        return $patterns + (array) config('threat-detection.llm_log_safety.patterns', []);
    }

    /**
     * The custom patterns as `regex => spec`: every rule that did not ship with
     * the package, validated once per process by RuleLoader.
     *
     * Two config formats are accepted per pattern:
     *
     *   '/regex/i' => 'My Label'                       // simple
     *   '/regex/i' => [                                // full control
     *       'label'     => 'My Label',                 // required
     *       'level'     => 'high',                     // low|medium|high
     *       'contexts'  => ['query', 'body'],          // default: all segments
     *       'validator' => 'luhn',                     // post-match checksum
     *   ]
     *
     * Malformed options fail open (the pattern still scans, unrestricted)
     * with a warning — a config mistake must never silently disable or
     * narrow a detection.
     *
     * @return array<string, array{label: string, level: ?string, contexts: ?array<int, string>, validator: ?string}>
     */
    public function getValidatedCustomPatterns(): array
    {
        if (self::$validatedCustomPatterns !== null) {
            return self::$validatedCustomPatterns;
        }

        $patterns = [];

        foreach ($this->rules()->all() as $rule) {
            if (!$rule->isBuiltin()) {
                $patterns[$rule->pattern] = [
                    'label' => $rule->name,
                    'level' => $rule->severity,
                    'contexts' => $rule->contexts,
                    'validator' => $rule->validator,
                ];
            }
        }

        return self::$validatedCustomPatterns = $patterns;
    }

    /** Drop everything cached, so changed config takes effect (tests, Octane reloads). */
    public static function flushCaches(): void
    {
        self::$defaultPatterns = null;
        self::$validatedCustomPatterns = null;
        self::$ruleSet = null;
        self::$labelCategoryMap = null;
        self::$hasAlwaysRunPatterns = null;
        self::$evasionPatterns = null;
        self::$threatLevelCache = [];
        self::$levelKeywords = null;
    }
}
