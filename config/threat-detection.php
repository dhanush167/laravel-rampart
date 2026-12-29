<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Enable Threat Detection
    |--------------------------------------------------------------------------
    |
    | Enable or disable the threat detection system globally.
    |
    */
    'enabled' => env('THREAT_DETECTION_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Enabled Environments
    |--------------------------------------------------------------------------
    |
    | Specify which environments should have threat detection enabled.
    | Set to null or empty array to enable in all environments.
    |
    */
    'enabled_environments' => ['production', 'staging', 'local'],

    /*
    |--------------------------------------------------------------------------
    | Database Table Name
    |--------------------------------------------------------------------------
    |
    | The name of the table where threat logs will be stored.
    |
    */
    'table_name' => env('THREAT_DETECTION_TABLE', 'threat_logs'),

    /*
    |--------------------------------------------------------------------------
    | Home Country
    |--------------------------------------------------------------------------
    |
    | Your country's ISO 3166-1 alpha-2 code (e.g. 'US', 'GB'). Used by
    | geo-enrichment to flag foreign IPs. Unset, nothing is flagged foreign.
    |
    */
    'home_country' => env('THREAT_DETECTION_HOME_COUNTRY'),

    /*
    |--------------------------------------------------------------------------
    | Only Paths (Whitelist Mode)
    |--------------------------------------------------------------------------
    |
    | If this array is NOT empty, ONLY these paths will be scanned.
    | All other paths are automatically skipped. This can dramatically
    | reduce overhead on high-traffic apps. Supports wildcard patterns.
    |
    | Leave empty (default) to scan all routes (subject to skip_paths).
    |
    */
    'only_paths' => [
        // 'admin/*',
        // 'api/*',
        // 'login',
        // 'register',
    ],

    /*
    |--------------------------------------------------------------------------
    | Skip Paths
    |--------------------------------------------------------------------------
    |
    | Paths that should be skipped from threat detection.
    | Supports wildcard patterns.
    |
    | Nothing sent to these paths is scanned or recorded, so list only what
    | takes no input: assets, health checks. A banned or blocklisted address is
    | still refused on them. Livewire is not listed on purpose: every action on a
    | Livewire or Filament page is a request to livewire/update.
    |
    */
    'skip_paths' => [
        // Match against $request->path(), which has no leading "public/" segment.
        'assets/*',
        'images/*',
        'css/*',
        'js/*',
        'fonts/*',
        'build/*',
        'api/healthcheck',
        'favicon.ico',
        '_debugbar/*',
        'telescope/*',
        'horizon/*',
    ],

    /*
    |--------------------------------------------------------------------------
    | Minimum Confidence Threshold
    |--------------------------------------------------------------------------
    |
    | Threats scoring below this confidence threshold are silently
    | ignored and never written to the database. Set to 0 to log
    | everything. This is applied AFTER the detection_mode threshold.
    |
    | A request that the firewall refuses, or in monitor mode would
    | have refused, is written whatever its confidence.
    |
    */
    'min_confidence' => env('THREAT_DETECTION_MIN_CONFIDENCE', 0),

    /*
    |--------------------------------------------------------------------------
    | Max Detections Per Request
    |--------------------------------------------------------------------------
    |
    | Stop scanning after this many pattern matches per request.
    | A request with 5+ detections is clearly malicious — no need to find all 20.
    | Set to 0 (default) for unlimited detections.
    |
    */
    'max_detections_per_request' => env('THREAT_DETECTION_MAX_DETECTIONS', 0),

    /*
    |--------------------------------------------------------------------------
    | Scan Windows (padding resistance)
    |--------------------------------------------------------------------------
    |
    | Query, body and header data is scanned in windows of `window_bytes`,
    | overlapping by `window_overlap` so a payload on a boundary is still whole
    | in one of them, up to `max_windows` per segment. With the defaults that is
    | about 60 KB per segment. Each regex still never sees more than one window.
    |
    | Scanning only the first 8 KB let an attacker put filler in front of a
    | payload and move it out of sight. Raising max_windows costs CPU on large
    | requests; lowering it brings that gap back.
    |
    | A segment longer than the budget is first reduced to the fields that could
    | carry an attack (the cheap pre-screen clears the rest), so filler in one
    | field cannot hide a payload in another. It is then reported as "Oversized
    | Request Segment" so the size is never silent. Set flag_oversized to false
    | to turn that off, or oversized_level to low|medium|high.
    |
    | A body that is not a form or JSON (XML, text, GraphQL) is read in full up
    | to 64 KB. Beyond that only its first and last bytes are read, from the
    | stream and never buffered whole, and the request is reported as oversized.
    |
    | 'cookies.skip' adds cookie names (fnmatch) to the ones never scanned. The
    | session, the XSRF token, remember-me and anything that is a Laravel
    | encrypted value are always skipped. 'cookies.enabled' turns cookie
    | scanning off.
    |
    | 'allowed_hosts' (fnmatch, e.g. ['example.com', '*.example.com']) reports a
    | request whose Host header is not on the list as "Host Header Mismatch".
    | Empty by default: only you know the names your application answers to.
    |
    | Pair this with a request-size limit at your web server: it is the only way
    | to bound what is read at all.
    |
    */
    'scan' => [
        'window_bytes' => env('THREAT_DETECTION_SCAN_WINDOW_BYTES', 8000),
        'window_overlap' => env('THREAT_DETECTION_SCAN_WINDOW_OVERLAP', 512),
        'max_windows' => env('THREAT_DETECTION_SCAN_MAX_WINDOWS', 8),
        'flag_oversized' => env('THREAT_DETECTION_SCAN_FLAG_OVERSIZED', true),
        'oversized_level' => env('THREAT_DETECTION_SCAN_OVERSIZED_LEVEL', 'medium'),
        'cookies' => [
            'enabled' => true,
            'skip' => [],
        ],
        'allowed_hosts' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Uploads
    |--------------------------------------------------------------------------
    |
    | Look at the files in a request, not only the form fields around them: an
    | executable extension (shell.php, or shell.php.jpg for the Apache setups
    | that run any extension in the name), PHP code in the first bytes of any
    | file, and a script inside an SVG. 'scan_bytes' is how much of each file
    | is read. The file is never stored, moved or changed.
    |
    | An application that lets people upload source code will want to turn
    | this off, or exclude the upload route's findings.
    |
    */
    'uploads' => [
        'enabled' => env('THREAT_DETECTION_UPLOADS', true),
        'scan_bytes' => 65536,
    ],

    /*
    |--------------------------------------------------------------------------
    | Safe Fields (False Positive Reduction)
    |--------------------------------------------------------------------------
    |
    | Field names listed here are excluded from threat detection scanning.
    | Use this for fields that legitimately contain code, HTML, or SQL-like
    | content (e.g., CMS editors, code snippet fields, search queries).
    |
    | This applies to both query parameters and POST body fields.
    | Example: ['content', 'body', 'html', 'description', 'code', 'query_text']
    |
    */
    'safe_fields' => [],

    /*
    |--------------------------------------------------------------------------
    | Safe Paths (Path-Aware False Positive Reduction)
    |--------------------------------------------------------------------------
    |
    | Like safe_fields, but matches by dot-notation *path* into the request
    | (query or JSON/form body) instead of by field name anywhere. This is more
    | precise for nested JSON APIs: exclude one specific field's value without
    | exempting that key everywhere it appears.
    |
    | Supports fnmatch wildcards. Detection scans only leaf string values, so a
    | legitimate search term containing SQL keywords no longer trips a pattern
    | once its path is listed here.
    |
    | Example: ['search.query', 'filters.*.value', 'content.*.body']
    |
    */
    'safe_paths' => [],

    /*
    |--------------------------------------------------------------------------
    | 404 Probe Tracking
    |--------------------------------------------------------------------------
    |
    | Detect reconnaissance probes hitting known vulnerable paths.
    | These requests have no malicious payload — just the URL itself
    | is suspicious (e.g., /wp-admin on a non-WordPress site).
    | Logs to threat_logs with [probe] type tag.
    |
    */
    'probe_tracking' => [
        'enabled' => env('THREAT_DETECTION_PROBE_TRACKING', true),
        'default_level' => 'medium',
        'paths' => [
            // WordPress
            '/wp-admin' => 'WordPress Admin',
            '/wp-admin/*' => 'WordPress Admin',
            '/wp-login.php' => 'WordPress Login',
            '/wp-content/*' => 'WordPress Content',
            '/wp-includes/*' => 'WordPress Includes',
            '/xmlrpc.php' => 'WordPress XMLRPC',
            '/wp-cron.php' => 'WordPress Cron',
            '/wp-json/*' => 'WordPress REST API',

            // PHP / Config files
            '/.env' => 'Environment File',
            '/.env.backup' => 'Environment Backup',
            '/.env.old' => 'Environment Backup',
            '/phpinfo.php' => 'PHPInfo',
            '/info.php' => 'PHPInfo',
            '/.git/config' => 'Git Config',
            '/.git/HEAD' => 'Git HEAD',
            '/.svn/*' => 'SVN Directory',
            '/.htaccess' => 'Apache Config',
            '/web.config' => 'IIS Config',
            '/composer.json' => 'Composer File',
            '/composer.lock' => 'Composer Lock',
            '/package.json' => 'NPM Package File',

            // Database management
            '/phpmyadmin' => 'phpMyAdmin',
            '/phpmyadmin/*' => 'phpMyAdmin',
            '/pma' => 'phpMyAdmin',
            '/pma/*' => 'phpMyAdmin',
            '/adminer' => 'Adminer',
            '/adminer.php' => 'Adminer',

            // CMS / Admin panels
            '/administrator' => 'Joomla Admin',
            '/administrator/*' => 'Joomla Admin',

            // Server management
            '/cpanel' => 'cPanel',
            '/cgi-bin/*' => 'CGI Bin',
            '/server-status' => 'Apache Status',
            '/server-info' => 'Apache Info',

            // Backup / sensitive
            '/backup' => 'Backup Directory',
            '/backup/*' => 'Backup Directory',
            '/db.sql' => 'Database Dump',
            '/dump.sql' => 'Database Dump',
            '/database.sql' => 'Database Dump',

            // Technology probes (non-matching stack)
            '/*.asp' => 'ASP Probe',
            '/*.aspx' => 'ASPX Probe',
            '/*.jsp' => 'JSP Probe',

            // Framework / dependency exploit paths (path itself is the attack)
            '/vendor/phpunit/*' => 'PHPUnit RCE Probe',
            '/.aws/credentials' => 'AWS Credentials File',
            '/.ssh/id_rsa' => 'SSH Private Key Probe',
            '/.git/*' => 'Git Directory Probe',

            // Spring / Java
            '/actuator' => 'Spring Actuator',
            '/actuator/*' => 'Spring Actuator',

            // Swagger / API docs
            '/swagger' => 'Swagger UI',
            '/swagger/*' => 'Swagger UI',
            '/api-docs' => 'API Docs',
            '/api-docs/*' => 'API Docs',
        ],

        /*
        |----------------------------------------------------------------------
        | AI-infrastructure probes (opt-in, off by default)
        |----------------------------------------------------------------------
        |
        | Self-hosted LLM gateways are now a routine scanning target, and the
        | paths below are the ones attackers were measured hitting rather than
        | the ones that seemed likely. They come from Ollure, a honeypot
        | emulating the Ollama API, which recorded 290,887 interactions from
        | 2,793 unique source IPs over 84 days across four deployments:
        | mostly automated discovery, fingerprinting and model enumeration,
        | but also path traversal, SSRF, RCE, cryptomining payloads, resource
        | exhaustion and prompt injection.
        |
        |   OllamaDrama: Designing and Deploying a Honeypot to Measure Attacks
        |   on Exposed LLM Infrastructure — Elzer, Johansen & Vasilomanolakis,
        |   Technical University of Denmark, 2026. arXiv:2609.29757
        |
        | OFF by default: switching it on is the only thing that changes what
        | an existing install reports.
        |
        | Route-aware, unlike the general list above. A pack path that a real
        | route in your app serves — a tags API at /api/tags, a chat widget at
        | /api/chat — is your own traffic and is not logged. A fallback route
        | or a single-parameter catch-all (an SPA's {any}) answers every path,
        | so it does not count as serving one.
        |
        | Entries may be a plain label, or ['label' => ..., 'level' => ...]
        | where one path deserves a different severity from the rest.
        |
        */
        'ai_infrastructure' => [
            'enabled' => env('THREAT_DETECTION_AI_PROBES', false),

            // Applies to every entry below that does not set its own level.
            // Higher than the general probe default: these paths exist on
            // almost no public app, so a request for one is a deliberate hunt
            // for exposed model infrastructure rather than broad spraying.
            'level' => 'high',

            'paths' => [
                // Ollama REST API — default port 11434, commonly proxied.
                // Enumeration first: what is running, and what is loaded.
                '/api/tags' => 'Ollama Model Enumeration',
                '/api/ps' => 'Ollama Running Models',
                '/api/show' => 'Ollama Model Details',
                '/api/version' => 'Ollama Version Probe',

                // Model management. Abuse of these is how an exposed instance
                // gets turned into someone else's compute, and /api/pull is
                // also the SSRF vector: the paper observed a pull request
                // whose "name" was an internal URL.
                '/api/pull' => 'Ollama Model Pull',
                '/api/push' => 'Ollama Model Push',
                '/api/create' => 'Ollama Model Create',
                '/api/copy' => 'Ollama Model Copy',
                '/api/delete' => 'Ollama Model Delete',

                // Inference endpoints — free compute, and the way in for
                // prompt injection against a self-hosted model.
                '/api/generate' => 'Ollama Inference Probe',
                '/api/chat' => 'Ollama Chat Probe',
                '/api/embed' => 'Ollama Embedding Probe',
                '/api/embeddings' => 'Ollama Embedding Probe',

                // OpenAI-compatible surface, exposed by Ollama, LiteLLM,
                // vLLM, LocalAI, Open WebUI and most gateways.
                '/v1/models' => 'OpenAI-Compatible Model Enumeration',
                '/v1/chat/completions' => 'OpenAI-Compatible Inference Probe',
                '/v1/completions' => 'OpenAI-Compatible Inference Probe',
                '/v1/embeddings' => 'OpenAI-Compatible Embedding Probe',
                '/v1/responses' => 'OpenAI Responses API Probe',

                // Other commercial API shapes, probed through misconfigured
                // proxies that might leak a paid key. GreyNoise recorded one
                // campaign making 80,469 sessions in 11 days across 73+ model
                // endpoints in both OpenAI-compatible and Gemini formats.
                '/v1/messages' => 'Anthropic-Compatible Messages Probe',
                '/v1beta/models' => 'Gemini Model Enumeration',
                '/v1beta/models/*' => 'Gemini Inference Probe',

                // Model Context Protocol servers.
                '/mcp' => 'MCP Server Probe',
                '/mcp/*' => 'MCP Server Probe',
                '/sse' => 'MCP SSE Transport Probe',

                // Agent/IDE configuration files. Not infrastructure: these are
                // read for the instructions inside them, which is a different
                // and more interesting intent.
                '/.cursor/rules' => 'Agent Rules File Probe',
                '/.cursor/*' => 'Agent Config Probe',
                '/.aider.conf.yml' => 'Agent Config Probe',
                '/.continue/*' => 'Agent Config Probe',
                '/AGENTS.md' => 'Agent Instructions Probe',
                '/CLAUDE.md' => 'Agent Instructions Probe',
                '/llms.txt' => 'Agent Instructions Probe',

                // AI application frameworks with known RCE / auth-bypass
                // history. Dated so they can be pruned when they stop being
                // worth the entry.
                '/api/v1/validate/code' => 'Langflow Code Validation (CVE-2025-3248, 2025)',
                '/health_check' => 'Langflow Health Probe',
                '/api/kernels/*' => 'Notebook Kernel Probe',
                '/lsp/*' => 'marimo LSP Probe',
                '/@file/*' => 'marimo File Access Probe',
                '/litellm/*' => 'LiteLLM Admin Probe',
                '/key/generate' => 'LiteLLM Key Generation Probe',
                '/ollama/*' => 'Open WebUI Ollama Proxy Probe',
                '/rag/api/*' => 'Open WebUI RAG Probe',
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Auth Paths
    |--------------------------------------------------------------------------
    |
    | Paths that need smart detection (allow legitimate credentials,
    | block actual attacks).
    |
    */
    'auth_paths' => [
        'login',
        'api/login',
        'auth/*',
        'api/auth/*',
        'oauth/*',
        'api/oauth/*',
        'register',
        'api/register',
        'password/*',
        'api/password/*',
    ],

    /*
    |--------------------------------------------------------------------------
    | Content Paths
    |--------------------------------------------------------------------------
    |
    | Paths where rich user content is expected (blog editors, CMS, comments).
    | On these paths, only HIGH severity patterns will trigger detection.
    | Medium and low severity matches are suppressed to reduce false positives.
    |
    */
    'content_paths' => [
        // 'admin/posts/*',
        // 'admin/pages/*',
        // 'blog/*/edit',
        // 'comments',
        // 'api/posts',
    ],

    /*
    |--------------------------------------------------------------------------
    | Whitelisted IPs
    |--------------------------------------------------------------------------
    |
    | IPs that should be excluded from threat detection.
    | Supports CIDR notation.
    |
    */
    'whitelisted_ips' => array_filter(array_map('trim', explode(',', (string) env('THREAT_DETECTION_WHITELISTED_IPS', '')))),

    /*
    |--------------------------------------------------------------------------
    | Blocklisted IPs (Operator Denylist)
    |--------------------------------------------------------------------------
    |
    | A static, operator-maintained denylist consumed by the
    | ThreatDetection::isBlocklisted($ip) helper. Supports CIDR notation.
    | ThreatDetectionMiddleware never refuses a request based on this list.
    | FirewallMiddleware does, but only in firewall.mode = enforce (see the
    | 'firewall' block). whitelisted_ips wins on overlap.
    |
    */
    'blocklisted_ips' => array_filter(array_map('trim', explode(',', (string) env('THREAT_DETECTION_BLOCKLISTED_IPS', '')))),

    /*
    |--------------------------------------------------------------------------
    | DDoS Protection
    |--------------------------------------------------------------------------
    |
    | Configure DDoS detection thresholds.
    |
    */
    'ddos' => [
        'threshold' => env('THREAT_DETECTION_DDOS_THRESHOLD', 300),
        'window' => env('THREAT_DETECTION_DDOS_WINDOW', 60),
    ],

    /*
    |--------------------------------------------------------------------------
    | Threat Levels
    |--------------------------------------------------------------------------
    |
    | Map keywords to threat severity levels.
    |
    */
    'threat_levels' => [
        'high' => ['XSS', 'SQL Injection', 'SQL DDL', 'SQL DML', 'SQL File', 'SQL Hex', 'RCE', 'Token', 'Password', 'JWT', 'Deserialization', 'Serialization', 'Metadata Access', 'Evasion', 'Encoding', 'Shellshock', 'Spring4Shell', 'PowerShell', 'Windows CMD', 'CRLF', 'Null Byte', 'SSTI', 'LDAP', 'XPath', 'PHP assert', 'PHP create_function', 'PHP preg_replace', 'HTTP Request Smuggling', 'Prototype Pollution', 'Prototype Chain', 'SSI Injection', 'Drupalgeddon', 'PHPUnit RCE', 'Log4j', 'JNDI', 'XXE', 'IFSC', 'Web Shell', 'File Manager', 'Reverse Shell', 'Encoded Eval', 'SQLi', 'Time-based', 'Benchmark', 'Sleep Attack', 'API Key'],
        'medium' => ['Directory Traversal', 'LFI', 'SSRF', 'Sensitive', 'Config', 'Session', 'Command Chain', 'Recon Tool', 'Raw PHP', 'Open Redirect', 'LF Injection', 'Windows Script', 'Windows Net', 'SQL ORDER', 'SQL HAVING', 'SQL UNHEX', 'GraphQL', 'Spring Boot Actuator', 'PHP System Info', 'PHP User Info', 'PHP Remote Include', 'File Inclusion', 'JavaScript URI'],
        'low' => ['User-Agent', 'JS Redirect', 'SEO Bot', 'Empty', 'Rate', 'Command-line Downloader', 'DNS Rebinding'],
    ],

    /*
    |--------------------------------------------------------------------------
    | API Route Filtering
    |--------------------------------------------------------------------------
    |
    | Drops threats at the listed severities on any route whose path contains
    | "/api/". Intended to keep first-party API chatter out of the log.
    |
    | IMPORTANT: the default suppresses MEDIUM as well as low, and several
    | attacks that are delivered mainly through API endpoints are classified
    | medium — SSRF (including the AWS/GCP metadata endpoints), directory
    | traversal, LFI protocol usage, command chain injection and open redirect.
    | With the default in place those are detected and then discarded before
    | being written.
    |
    | If your app is API-first, set this to ['low'] to keep medium-severity
    | attacks visible while still suppressing routine low-severity noise:
    |
    |   'suppress_levels' => ['low'],
    |
    */
    'api_route_filtering' => [
        'enabled' => true,
        'suppress_levels' => ['low', 'medium'],

        // Labels (matched as a substring) that stay reported on an API route
        // whatever suppress_levels says. SSRF, traversal and file inclusion are
        // medium, and an API is where a URL or a file name arrives as a
        // parameter, so the filter used to silence the attacks an API is most
        // exposed to. Set to [] to restore that.
        'never_suppress' => ['SSRF', 'Directory Traversal', 'LFI'],
    ],

    /*
    |--------------------------------------------------------------------------
    | Rules
    |--------------------------------------------------------------------------
    |
    | Every pattern is a rule with a permanent numeric id (php artisan
    | threat-detection:rules lists them). The id is what an exclusion, a
    | stored row and a switch-off refer to, so renaming a label never detaches
    | them.
    |
    | 'paranoia_level' (1-4) keeps the rules at or below it. Each rule is graded
    | from 1 (precise, safe to act on anywhere) to 4 (noisy). The default of 4
    | runs everything, which is right for *recording*; a lower level is for when
    | you act on the result.
    |
    | 'disabled' switches rules off by id or by name: [110001, 'SQL SELECT Query'].
    |
    | 'paths' lists directories of your own rules. Every *.php file in one
    | returns a list of rules in the full form:
    |
    |   return [[
    |       'id'       => 5000001,                     // required, yours to number (use 1 to 7999999)
    |       'name'     => 'Internal Admin Probe',      // required: the label
    |       'pattern'  => '/\/internal-admin/i',        // required
    |       'severity' => 'high',                      // low|medium|high
    |       'paranoia' => 1,                           // 1-4
    |       'contexts' => ['path', 'query'],           // default: everywhere
    |       'category' => null,                        // keyword gate; null = always tried
    |       'validator' => null,                       // luhn|verhoeff
    |   ]];
    |
    | The older `regex => label` form in custom_patterns still works, unchanged.
    |
    */
    'rules' => [
        'paranoia_level' => env('THREAT_DETECTION_PARANOIA', 4),
        'disabled' => [],
        'paths' => [],

        // The built rules are kept as a PHP file (in storage/framework/cache unless
        // cache_path says otherwise) that OPcache serves from memory, so they are
        // not rebuilt on every request. Named after a hash of everything that goes
        // into them, so it never needs clearing.
        'cache' => true,
        'cache_path' => null,
    ],

    /*
    |--------------------------------------------------------------------------
    | Scoring
    |--------------------------------------------------------------------------
    |
    | Each distinct finding adds a weight by its severity to the request's
    | anomaly score, which is stored with every detection. A single high finding
    | (5) reaches the default threshold on its own, two medium ones (3 + 3) do,
    | and one medium does not.
    |
    | Nothing acts on the score yet: it says what a request is worth, and the
    | threshold is where it counts as an attack. It is separate from the
    | confidence score, which is how sure the detector is rather than how much
    | it found.
    |
    */
    'scoring' => [
        'weights' => ['high' => 5, 'medium' => 3, 'low' => 2],
        'threshold' => env('THREAT_DETECTION_ANOMALY_THRESHOLD', 5),
    ],

    /*
    |--------------------------------------------------------------------------
    | Firewall (enforcement)
    |--------------------------------------------------------------------------
    |
    | Everything above records. This block decides whether the package ever
    | refuses a request, and it never does unless you say so.
    |
    |   'mode'   off      Nothing runs.
    |            monitor  (default) Detects, scores and records. Rows that WOULD
    |                     have been blocked say so (action_taken = would_block),
    |                     so you can see what enforcement would do before it does it.
    |            enforce  Refuses requests that reach the threshold, and bans repeat
    |                     offenders.
    |
    | Enforcement needs the FirewallMiddleware, registered globally in place of
    | ThreatDetectionMiddleware (docs/enforcement.md). With the old middleware the
    | package stays what it was: it never refuses anything.
    |
    | 'paranoia_level' (1-4) is the noisiest rule that may count towards a BLOCK.
    | Recording still uses every rule (rules.paranoia_level), so you see the noise
    | without acting on it. The default of 2 keeps the low-severity, prose-prone
    | rules ("select the best option from the list") from ever blocking anyone.
    |
    | 'enforce_paths' (monitor mode) are enforced anyway: roll out one area at a time.
    | 'monitor_paths' (enforce mode) are only monitored: health checks, webhooks.
    | The firewall runs before routing, so these are paths, not route names.
    |
    | 'whitelist': what a whitelisted address (whitelisted_ips) means.
    |   skip     Never inspected, as it always was. Nothing is recorded, nothing blocked.
    |   inspect  Still inspected and recorded, never blocked. A whitelisted address
    |            that starts attacking (a compromised partner) stays visible.
    | 'bypass_ips' are skipped entirely in either case: monitoring probes, your own scanner.
    |
    | 'response': what a blocked client sees. A request id and nothing else, never
    | the rule or the payload. 'view' names a Blade view of yours (it is given
    | $requestId and $message); JSON clients always get JSON.
    |
    | 'bans': after 'strikes' blocked requests within 'window' seconds an address
    | is banned for 'duration' seconds; each earlier ban in the last 30 days doubles
    | it, up to 'max_duration'. Automatic bans never touch a private or reserved
    | address, a Cloudflare edge address, or a whitelisted one (banning a proxy
    | bans everyone behind it), and stop altogether if more than 'max_per_window'
    | appear in ten minutes: that is a misconfiguration or an attack on you, not
    | a hundred attackers. They need a counter backend (see 'counters'). What
    | another site made a visitor's browser send is counted apart, and stops only
    | that kind of request: see docs/enforcement.md.
    |
    */
    'firewall' => [
        'mode' => env('THREAT_DETECTION_FIREWALL', 'monitor'),
        'paranoia_level' => env('THREAT_DETECTION_ENFORCE_PARANOIA', 2),
        'enforce_paths' => [],
        'monitor_paths' => [],
        'whitelist' => env('THREAT_DETECTION_WHITELIST_MODE', 'skip'),
        'bypass_ips' => array_filter(array_map('trim', explode(',', (string) env('THREAT_DETECTION_BYPASS_IPS', '')))),
        'response' => [
            'status' => 403,
            'view' => null,
            'message' => 'Request blocked.',
        ],
        'bans' => [
            'enabled' => env('THREAT_DETECTION_BANS', true),
            'strikes' => 3,
            'window' => 600,
            'duration' => 900,
            'max_duration' => 86400,
            'escalate' => true,
            'max_per_window' => 50,
            'max_active' => 10000,
            'allow_private' => false,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Limits and automated abuse
    |--------------------------------------------------------------------------
    |
    | What a single request cannot show: a client that is too fast, a login
    | guessed at, a scanner walking the site. Everything here counts in the
    | counter backend (see 'counters') and ACTS only in firewall.mode = enforce;
    | in monitor mode the same thing is recorded as would_block.
    |
    | 'policies' are named rate limits. Each is a number of requests per window of
    | seconds, counted per client (IPv6 clients by their /64):
    |
    |   'api' => [
    |       'limit'   => 120,                 // requests ...
    |       'per'     => 60,                  // ... per this many seconds
    |       'by'      => 'ip',                // ip | user | ['ip', 'field:email']
    |       'paths'   => ['api/*'],           // fnmatch; omit for every path
    |       'methods' => ['POST'],            // omit for every method
    |   ],
    |
    | A policy that counts per 'user' needs to know who that is, so it is applied
    | by the route middleware (->middleware('threat-detection.limit:api')), after
    | authentication. The others apply to every matching request. The window
    | slides, so a client cannot send a full allowance either side of a boundary.
    |
    | 'auth' defends the login. It counts FAILED logins (Laravel's Failed event,
    | so a customer who types the right password is never counted against) and
    | locks login attempts for 'lockout' seconds when:
    |   - one address fails 'max_failures' times for one username (brute force);
    |   - one address fails for 'max_usernames' different usernames (stuffing);
    | and records, without locking anyone out, when one username fails from
    | 'max_addresses' different addresses (a distributed attack on one account:
    | locking the account would let an attacker lock out its owner). 'paths' are
    | the login URLs (POST), and 'fields' the request fields that name the user.
    |
    | 'scanners' bans an address that walks the site: 'not_found' 404s inside
    | 'window' seconds, or 'probes' known-probe paths (/.env, /wp-admin) inside
    | 'probe_window'.
    |
    | 'bots': a client that says it is Googlebot (or Bingbot ...) is checked by
    | reverse and forward DNS, cached for 'trust_hours'. A verified crawler is never
    | rate limited or banned as a scanner (it has stale links, and crawls fast);
    | one that fails the check is treated as any other client. This exemption never
    | covers an attack in the request itself. At most 'max_lookups_per_minute'
    | checks are started: a lookup occupies a PHP worker for as long as the
    | resolver takes, and an attacker runs the DNS for their own addresses.
    |
    */
    'limits' => [
        'policies' => [],
        'auth' => [
            'enabled' => env('THREAT_DETECTION_AUTH_PROTECTION', true),
            'paths' => ['login'],
            'methods' => ['POST'],
            'fields' => ['email', 'username', 'login'],
            'window' => 900,
            'max_failures' => 5,
            'max_usernames' => 10,
            'max_addresses' => 10,
            'lockout' => 300,
        ],
        'scanners' => [
            'enabled' => env('THREAT_DETECTION_SCANNER_PROTECTION', true),
            'not_found' => 30,
            'window' => 60,
            'probes' => 5,
            'probe_window' => 300,
        ],
        'bots' => [
            'verify' => env('THREAT_DETECTION_BOT_VERIFICATION', true),
            'trust_hours' => 24,
            'max_lookups_per_minute' => 30,
            'allow' => [
                'googlebot' => ['.googlebot.com', '.google.com'],
                'bingbot' => ['.search.msn.com'],
                'applebot' => ['.applebot.apple.com'],
                'yandexbot' => ['.yandex.ru', '.yandex.net', '.yandex.com'],
                'baiduspider' => ['.baidu.com', '.baidu.jp'],
            ],
        ],
        'response' => [
            'status' => 429,
            'message' => 'Too many requests.',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Traffic statistics
    |--------------------------------------------------------------------------
    |
    | threat_logs says what was detected, and keeps one row per address and type
    | per five minutes, so it cannot say how much traffic there was or how much of
    | it was refused. This can. FirewallMiddleware counts requests, detections,
    | refusals, bans, limits and the rules that fired, in the counter backend and
    | after the response has been sent; threat-detection:rollup, which the
    | scheduler runs every minute, writes each finished minute to
    | threat_stats_minute. The dashboard charts and the metrics endpoint read that.
    |
    | Needs a counter backend, the scheduler, and the create_threat_stats_minute
    | migration. Without them nothing breaks: the charts are empty and the doctor
    | says why.
    |
    */
    'stats' => [
        'enabled' => env('THREAT_DETECTION_STATS', true),
        'retention_days' => 30,
    ],

    /*
    |--------------------------------------------------------------------------
    | Alerts
    |--------------------------------------------------------------------------
    |
    | Who is told when the firewall bans an address, a login is under attack, or
    | (if you ask for it) a high-severity request arrives. Slack uses the
    | notifications block below; a signed webhook and mail are added here. Alerts
    | are sent after the response, or from the queue when it is enabled, so a slow
    | chat service never slows a visitor, and a channel that fails is skipped.
    |
    | 'on' picks the kinds: ban, abuse (login attacks), digest (the scheduled
    | summary) and detection (every high-severity hit, which is a lot on a public
    | site, so it is off, and Slack has its own path for it).
    |
    | The throttle is per channel and per kind. After 'limit' alerts of one kind in
    | 'window' seconds the rest are dropped, with one message saying so, because an
    | attack from a thousand addresses should be one page, not a thousand.
    |
    | A webhook receives JSON with an X-Threat-Detection-Signature header,
    | t=<unix time>,v1=<hex HMAC-SHA256 of "<time>.<body>" with the secret>.
    | Verify it, and reject a time more than five minutes old. Without a secret the
    | request is not signed, and the doctor warns.
    |
    | Alerts carry an address, a rule's name and a reference id. Never a payload or
    | a username.
    |
    */
    'alerts' => [
        'on' => ['ban', 'abuse', 'digest'],

        'throttle' => [
            'limit' => 5,
            'window' => 600,
        ],

        'slack' => [
            'min_severity' => 'medium',
        ],

        'webhook' => [
            'url' => env('THREAT_DETECTION_ALERT_WEBHOOK', ''),
            'secret' => env('THREAT_DETECTION_ALERT_WEBHOOK_SECRET', ''),
            'min_severity' => 'medium',
        ],

        'mail' => [
            // Comma-separated in the environment, or an array here.
            'to' => env('THREAT_DETECTION_ALERT_MAIL', ''),
            'min_severity' => 'high',
            'subject' => '[Threat Detection]',
        ],

        // A summary of the last 'minutes', sent by the scheduler, and only when
        // something happened.
        'digest' => [
            'enabled' => env('THREAT_DETECTION_DIGEST', false),
            'minutes' => 60,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Edge (Cloudflare)
    |--------------------------------------------------------------------------
    |
    | Pushes the addresses this package has banned for a long time to a Cloudflare
    | IP List, so Cloudflare refuses them before they reach PHP. Reconciled every
    | five minutes by threat-detection:edge-sync: the list is made to match, and
    | only entries this package added (their comment starts with
    | "threat-detection") are ever touched. Cloudflare's own rule, which you write
    | once in the dashboard, decides what to do with the list ("IP Source Address
    | is in list ..." -> Block).
    |
    | The token needs only "Account Filter Lists: Edit". It is read from the
    | environment, never logged, and never sent anywhere but api.cloudflare.com.
    |
    | Off by default: this is the one place the package changes something outside
    | your own server.
    |
    */
    'edge' => [
        'cloudflare' => [
            'sync' => env('THREAT_DETECTION_CLOUDFLARE_SYNC', false),
            'token' => env('THREAT_DETECTION_CLOUDFLARE_TOKEN', ''),
            'account_id' => env('THREAT_DETECTION_CLOUDFLARE_ACCOUNT', ''),
            'list_id' => env('THREAT_DETECTION_CLOUDFLARE_LIST', ''),

            // Only bans that last at least this long are worth a list entry.
            'min_ban_minutes' => 60,

            // Cloudflare lists hold a limited number of entries.
            'max_items' => 5000,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Metrics
    |--------------------------------------------------------------------------
    |
    | A Prometheus endpoint (metrics.path, /threat-detection/metrics by default): totals of requests,
    | detections, refusals, bans and limits, the most frequent rules, active bans
    | and the firewall's mode. No addresses, no paths, no usernames.
    |
    | Closed unless enabled, and then closed to anyone without the bearer token.
    | 'allowed_ips' narrows it further when it is not empty.
    |
    */
    'metrics' => [
        'enabled' => env('THREAT_DETECTION_METRICS', false),
        'token' => env('THREAT_DETECTION_METRICS_TOKEN', ''),
        'path' => 'threat-detection/metrics',
        'allowed_ips' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Detection Mode (Sensitivity)
    |--------------------------------------------------------------------------
    |
    | Controls the overall strictness of threat detection.
    |
    | 'strict'   - All patterns active, low confidence threshold. Catches more
    |              but may produce more false positives.
    | 'balanced' - Default behavior. Confidence scoring active, standard thresholds.
    | 'relaxed'  - Only high-severity patterns trigger. Higher confidence threshold.
    |              Best for content-heavy sites that experience many false positives.
    |
    */
    'detection_mode' => env('THREAT_DETECTION_MODE', 'balanced'),

    /*
    |--------------------------------------------------------------------------
    | Context Weights
    |--------------------------------------------------------------------------
    |
    | Weight multipliers for where a pattern match was found in the request.
    | Higher weight = more suspicious. Used in confidence scoring.
    |
    */
    'context_weights' => [
        'path' => 1.5,   // The URL path itself — nothing legitimate hides there
        'raw' => 1.5,   // Still-encoded request; only evasion patterns scan it
        'query' => 1.5,   // Patterns in query strings are most suspicious
        'headers' => 1.3,   // Patterns in headers are suspicious
        'cookies' => 1.3,   // A cookie's value is not something a visitor types
        'referer' => 1.0,   // Whatever the visitor typed into somebody else's search box
        'params' => 1.5,    // A parameter's name, as sent, before PHP rewrites it
        'body' => 1.0,   // POST body is baseline (often contains legitimate content)
    ],

    /*
    |--------------------------------------------------------------------------
    | Notifications
    |--------------------------------------------------------------------------
    |
    | Configure notification channels for threat alerts.
    |
    */
    'notifications' => [
        'enabled' => env('THREAT_DETECTION_NOTIFICATIONS', false),
        'slack_channel' => env('THREAT_DETECTION_SLACK_CHANNEL', '#threat-alerts'),
        'slack_webhook' => env('THREAT_DETECTION_SLACK_WEBHOOK', ''),
        'slack_username' => env('THREAT_DETECTION_SLACK_USERNAME', 'ThreatBot'),
        'notify_levels' => ['high'],

        // At most this many alerts a minute (0 = no cap). A botnet is many
        // addresses, and each one would otherwise be a webhook call.
        'max_per_minute' => 20,
    ],

    /*
    |--------------------------------------------------------------------------
    | Custom Patterns
    |--------------------------------------------------------------------------
    |
    | Add your own regex patterns for threat detection. Two value formats are
    | supported per pattern:
    |
    |   '/regex/i' => 'My Label',                        // simple
    |   '/regex/i' => [                                  // full control
    |       'label'     => 'My Label',                   // required
    |       'level'     => 'high',                       // low|medium|high (default: derived from threat_levels keywords)
    |       'contexts'  => ['query', 'body'],            // query|body|headers (default: all segments)
    |       'validator' => 'luhn',                       // optional post-match checksum (see pattern_validators)
    |   ],
    |
    | An inline 'validator' takes precedence over the pattern_validators label
    | map. Malformed options fail open (the pattern still scans, unrestricted)
    | with a logged warning — a config mistake never silently disables or
    | narrows a detection.
    |
    */
    'custom_patterns' => [

        // Credential & Token Leaks
        '/access[_-]?token\s*=\s*["\']?[A-Za-z0-9\-_\.=]{32,}/i' => 'Access Token Leak',
        '/session[_-]?id\s*=\s*["\']?[A-Za-z0-9\-]{20,}/i' => 'Session ID Leak',
        '/\bpassword\s*=\s*["\']?.{8,40}["\']?/i' => 'Password Exposure',
        '/api[_-]?key\s*[=:]\s*["\']?[A-Za-z0-9\-_]{20,}/i' => 'API Key Exposure',
        '/bearer\s+[A-Za-z0-9\-_\.]{20,}/i' => 'Bearer Token Detected',

        // Sensitive File Access
        '/config\.(json|php|env)/i' => 'Sensitive Config File Access',
        '/\.env(\.|$)/i' => 'Environment File Access',
        '/composer\.(json|lock)/i' => 'Composer File Access',
        '/package(-lock)?\.json/i' => 'Package File Access',
        '/\.git(\/|\\\\)/i' => 'Git Directory Access Attempt',
        '/\.ssh(\/|\\\\)/i' => 'SSH Directory Access Attempt',
        '/\.aws(\/|\\\\)credentials/i' => 'AWS Credentials Access',
        '/web\.config|\.htaccess/i' => 'Server Config Access',
        '/phpinfo\(/i' => 'PHPInfo Function Call',

        // Path Traversal & Admin Access
        //
        // NOTE: these match the request path itself. Each is narrow — bare
        // "/admin" matches, "/admin/users" does not — but if your app serves
        // one of these routes legitimately you will see a low-severity entry
        // per IP every 5 minutes. Add the route to skip_paths (above) to
        // silence it, or delete the pattern here.
        '/\/admin\b(?![-\/])/i' => 'Admin Path Access Attempt',
        '/\/internal\b/i' => 'Internal Endpoint Probe',
        '/\/legacy\b/i' => 'Legacy System Access',
        '/\/backup\b/i' => 'Backup Directory Probe',
        '/\/test\b/i' => 'Test Endpoint Probe',
        '/\/debug\b/i' => 'Debug Endpoint Probe',
        '/\/console\b/i' => 'Console Access Attempt',

        // XSS Variants
        '/%3Cscript%3E/i' => 'Encoded XSS Detected',
        '/document\.location\s*=\s*["\']?.+/i' => 'JS Redirect',
        '/(fromCharCode|decodeURI|atob)\s*\(/i' => 'Obfuscated JS',
        '/<iframe\b[^>]*>/i' => 'Iframe Injection',
        '/<embed\b[^>]*>/i' => 'Embed Tag Injection',
        '/<object\b[^>]*>/i' => 'Object Tag Injection',
        '/\bonfocus\s*=/i' => 'OnFocus Event Handler',
        '/\bonerror\s*=/i' => 'OnError Event Handler',

        // Code Injection
        '/<\?php/i' => 'Raw PHP Code Detected',
        '/\{\{[^}]+\}\}/' => 'Blade/Liquid Template Injection',
        '/<%(=)?\s*[^%]{1,500}%>/s' => 'JSP/ASP Template Injection',
        '/\$\{[^}]+\}/i' => 'Expression Language Injection',

        // XXE (XML External Entity)
        '/<!ENTITY/i' => 'XXE Entity Declaration',
        '/<!DOCTYPE.*ENTITY/is' => 'XXE DOCTYPE Attack',

        // Log4j / Log4Shell
        '/\$\{jndi:(ldap|rmi|dns):\/\//i' => 'Log4j/Log4Shell Attack',
        '/\$\{jndi:/i' => 'JNDI Injection Attempt',

        // SSRF & DNS Rebinding
        '/169\.254\.169\.254/i' => 'AWS Metadata SSRF',
        '/metadata\.google\.internal/i' => 'GCP Metadata SSRF',
        '/\b(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.\d+\.\d+/i' => 'Private IP Access',

        // SQL Injection Variants
        '/\b(select|union|drop)\b\s+\*?\s*\bfrom\b\s+\w+/i' => 'SQLi Variant',
        '/\bwaitfor\s+delay\b/i' => 'SQL Time-based Blind',
        '/\bbenchmark\s*\(/i' => 'SQL Benchmark Attack',
        '/\bsleep\s*\(/i' => 'SQL Sleep Attack',
        '/\bconcat\s*\(/i' => 'SQL Concat Function',

        // NoSQL Injection
        '/\$ne\s*:|[\[\{]\s*\$ne\s*:/i' => 'NoSQL $ne Injection',
        '/\$gt\s*:|[\[\{]\s*\$gt\s*:/i' => 'NoSQL $gt Injection',
        '/\$regex\s*:/i' => 'NoSQL Regex Injection',
        '/\$where\s*:/i' => 'NoSQL $where Injection',

        // Command Injection
        '/\bcurl\s+["\']?https?:\/\//i' => 'Command Line Tool (curl)',
        '/\bwget\s+["\']?https?:\/\//i' => 'Command Line Tool (wget)',
        '/\bnc\s+-/i' => 'Netcat Usage',
        '/\/bin\/(bash|sh|zsh)/i' => 'Shell Execution Attempt',
        '/\bchmod\s+777/i' => 'Dangerous Permission Change',

        // Debug & Dev Tools
        '/--inspect\b/i' => 'Node.js Debug Mode',
        '/PHPSESSID=[a-zA-Z0-9]{10,}/i' => 'PHP Session Exposure',
        '/XDEBUG_SESSION/i' => 'XDebug Session',
        '/\btrace[_-]?id\b/i' => 'Trace ID Exposure',

        // API Abuse
        '/\b(v1|v2|v3)\/users\/\d+/i' => 'API User Enumeration',
        '/\/api\/.*\?.*limit=\d{3,}/i' => 'API High Limit Request',
        '/\/graphql[^{]{0,200}\{[^}]{0,1000}\}/is' => 'GraphQL Query Detected',

        // IDOR (Insecure Direct Object Reference)
        '/\/user(s)?\/\d+\/delete/i' => 'User Deletion Attempt',
        '/\/admin\/\d+/i' => 'Admin ID Enumeration',

        // Malware & Web Shells
        // The names are three letters long and turn up in random ids, so they
        // count only as the start of a word, and as a shell or a script file.
        '/(?<![a-z0-9])(?:b374k|(?:c99|r57|c100|wso)(?:[\w.-]{0,12}(?:shell|\.(?:php\d?|phtml|phar|txt)\b)|[ +]shell))/i' => 'Web Shell Signature',
        '/FilesMan/i' => 'File Manager Shell',
        '/eval\s*\(\s*base64_decode/i' => 'Encoded Eval Execution',

        // Bot & Scanner Detection
        '/\b(sqlmap|havij|acunetix|netsparker|appscan|burp)/i' => 'Security Scanner Detected',
        '/\b(masscan|zmap)\b/i' => 'Port Scanner',
        '/(python-requests|go-http-client)/i' => 'Scripted Request',

        // Crypto Mining
        '/coinhive|cryptonight|monero/i' => 'Crypto Mining Script',

        // Reverse Shell
        '/bash\s+-i\s*>|\/dev\/tcp/i' => 'Reverse Shell Attempt',
        '/nc\s+-e\s+\/bin/i' => 'Netcat Reverse Shell',
    ],

    /*
    |--------------------------------------------------------------------------
    | Regional PII Packs (opt-in)
    |--------------------------------------------------------------------------
    |
    | Personal-data identifiers are only meaningful where they are issued: a
    | ten-digit run is a mobile number in one country and an order id in the
    | next. So each country's patterns are a pack that is off until you turn it
    | on, and each pack's labels are redacted from stored payloads while it is
    | on.
    |
    |   'india'   Aadhaar (Verhoeff-checked), PAN, mobile number, bank account
    |             number, IFSC code
    |
    | Patterns of your own go in `custom_patterns` above; one of yours for the
    | same regex replaces the pack's.
    |
    */
    'regional_packs' => [
        'india' => env('THREAT_DETECTION_PII_INDIA', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | Post-Match Validators (Checksum-Aware False Positive Reduction)
    |--------------------------------------------------------------------------
    |
    | A regex alone can't express every constraint: any 16-digit run matches a
    | card-number pattern, but a real card number also passes the Luhn
    | checksum. Map a pattern label (default or custom) to a named validator
    | and a regex hit only counts when at least one matched value passes it.
    | (A custom pattern can also name its validator inline.)
    |
    | Available validators:
    |
    |   'luhn'      Luhn checksum (credit/debit card numbers)
    |   'verhoeff'  Verhoeff checksum (Indian Aadhaar numbers)
    |
    | An unknown validator name fails open (the match still counts, with a
    | warning logged once), so a typo can never silently disable a pattern.
    |
    | Example — only checksum-valid card numbers trip a custom card pattern:
    |
    |   'custom_patterns'    => ['/\b(?:\d[ -]?){13,19}\b/' => 'Card Number Detected'],
    |   'pattern_validators' => ['Card Number Detected' => 'luhn'],
    |
    */
    'pattern_validators' => [],

    /*
    |--------------------------------------------------------------------------
    | Redaction (Do Not Store What You Detect)
    |--------------------------------------------------------------------------
    |
    | Without this, detecting sensitive data causes that data to be written to
    | the log in cleartext: an Aadhaar number, a PAN, a bank account or a
    | password is matched, and the request payload containing it — plus the URL
    | if it was in the query string — is stored verbatim and kept for the whole
    | retention period. The detector becomes a second, concentrated copy of
    | exactly what it warns you about, readable by anyone with dashboard or
    | database access.
    |
    | When a pattern whose label is listed below fires, the value it matched is
    | masked in the stored payload and URL. Detection is unaffected — it has
    | already happened by then — so you still get the alert, the endpoint and
    | the attacking IP, without the secondary store.
    |
    | This does not replace safe_fields / safe_paths. Those stop a field being
    | *scanned* at all; this lets you keep scanning and stop storing.
    |
    */
    'redact' => [
        'enabled' => env('THREAT_DETECTION_REDACT', true),

        'mask' => '[REDACTED]',

        /*
         * Field names whose value must never be written to the log, whether
         * or not a detection pattern noticed it.
         *
         * This is the counterpart to 'labels' below, and it exists because
         * labels alone could not do the job. The credential patterns are
         * written for the wire form (password=hunter2), while every scanned
         * segment is json_encoded first — "password":"hunter2" — so the
         * closing quote sits between the key and the separator and the
         * pattern never matches. Redaction keyed on those labels therefore
         * never ran on an ordinary login form, and any request that tripped
         * any other pattern stored the password in cleartext.
         *
         * Matching is on the field name in either shape: "field": "value" in
         * a JSON segment, and field=value in a query string. Only the value is
         * replaced, so you can still see that a credential was present.
         *
         * A listed name also covers any longer name that ends in it:
         * 'api_key' masks X-Partner-Api-Key, 'token' masks X-Vault-Token and
         * session_token. A name that only starts with one, such as
         * password_hint, is kept.
         *
         * This is not the same as safe_fields. safe_fields stops a field being
         * *scanned*; this lets you keep scanning it and stop storing it.
         */
        'fields' => [
            // Passwords, in the shapes Laravel's own forms use
            'password',
            'password_confirmation',
            'current_password',
            'new_password',
            'old_password',
            'passwd',
            'pwd',
            // Application secrets
            'secret',
            'client_secret',
            'api_key',
            'apikey',
            'api_secret',
            'private_key',
            // Session and request tokens
            'token',
            '_token',
            'access_token',
            'refresh_token',
            'id_token',
            'auth_token',
            'csrf_token',
            'xsrf_token',
            'session_id',
            'sessionid',
            'phpsessid',
            'authorization',
            // Payment and step-up material
            'card_number',
            'credit_card',
            'cvv',
            'cvc',
            'pin',
            'otp',
        ],

        // Labels whose matched value must never be written to the log.
        'labels' => [
            // Credentials and session material
            'Password Exposure',
            'API Key Exposure',
            'Access Token Leak',
            'Bearer Token Detected',
            'Session ID Leak',
            'JWT Token Found',
            'CSRF Token Reference',
            'PHP Session Exposure',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Web Dashboard
    |--------------------------------------------------------------------------
    |
    | Enable built-in web dashboard for viewing threat logs.
    |
    | WHO CAN OPEN IT is decided by two Gates, not by this file:
    |
    |   viewThreatDetection    the dashboard and every read endpoint
    |   manageThreatDetection  marking a false positive, deleting an exclusion
    |                          rule (either one switches a detection off)
    |
    | Until you define them they allow the `local` environment only, so in
    | production nobody gets in. Define them in a service provider's boot():
    |
    |   Gate::define('viewThreatDetection', fn (?User $user) => $user?->is_admin);
    |   Gate::define('manageThreatDetection', fn (?User $user) => $user?->is_admin);
    |
    | `middleware` runs first. It needs the session, so keep `web`; add `auth`
    | if you want guests redirected to your login page instead of getting a 403.
    |
    */
    'dashboard' => [
        'enabled' => env('THREAT_DETECTION_DASHBOARD', false),
        'path' => env('THREAT_DETECTION_DASHBOARD_PATH', 'threat-detection'),
        'middleware' => ['web'],

        // Send Content-Security-Policy, X-Frame-Options, X-Content-Type-Options
        // and Referrer-Policy with the dashboard. Turn off only if you have
        // published and customised the view to load assets from other origins.
        'security_headers' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | API Routes
    |--------------------------------------------------------------------------
    |
    | A REST API for external clients (scripts, a SIEM, your own front end).
    | Off by default: the dashboard does not use it, it has its own copy of these
    | endpoints under its path. Turn it on only if something outside the
    | dashboard needs the data.
    |
    | The routes expose attacker IPs and payloads. They are checked against the
    | same two Gates as the dashboard (see above), so define those first, and
    | add the middleware that identifies the caller. For bearer tokens that is
    | usually:
    |
    |   'middleware' => ['api', 'auth:sanctum'],
    |
    | `api` alone has no session, so without an authenticating middleware the
    | gate sees a guest.
    |
    */
    'api' => [
        'enabled' => env('THREAT_DETECTION_API', false),
        'prefix' => env('THREAT_DETECTION_API_PREFIX', 'api/threat-detection'),
        'middleware' => ['api'],
        'throttle' => env('THREAT_DETECTION_API_THROTTLE', '60,1'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Actor signals (opt-in, off by default)
    |--------------------------------------------------------------------------
    |
    | Substrate, not a detection. Nothing here reports a threat; it records the
    | attempt-level evidence that threat_logs deliberately cannot hold, so the
    | detections built on top of it have something to read.
    |
    | Why a second table. A detection is written to threat_logs once per IP per
    | type per five minutes, which is what stops a flood becoming a write per
    | request. It also means twenty distinct encodings of one injection collapse
    | into a single row — and those nineteen suppressed attempts are precisely
    | the evidence that somebody is iterating on a payload until it lands.
    |
    | Why fingerprints rather than payloads. An LLM can synthesise
    | structurally diverse payloads with identical behaviour; prompting it with
    | its earlier variants made them hard to cluster for some ML classifiers,
    | while a signature on the parts that stayed fixed still matched every one.
    | That study generated malware, not web payloads, so read it as an
    | analogy. This package already normalises payloads to a fixed point before
    | matching, so the fingerprint is taken there: variants that normalise to
    | the same text share one.
    |
    |   The Infinite Mutation Engine? Measuring Polymorphism in LLM-Generated
    |   Offensive Code — Universidad Carlos III de Madrid, 2026.
    |   arXiv:2605.03619
    |
    | Write profile. One row per *distinct* normalised payload per actor per
    | window: a repeat adds nothing, a new variant adds one row. Nothing is
    | written for a request that matched no pattern, so clean traffic never
    | touches this table.
    |
    | Requires the create_threat_actor_signals_table migration:
    |
    |   php artisan vendor:publish --tag=threat-detection-migrations
    |   php artisan migrate
    |
    */
    'actor_signals' => [
        'enabled' => env('THREAT_DETECTION_ACTOR_SIGNALS', false),

        'table' => env('THREAT_DETECTION_ACTOR_SIGNALS_TABLE', 'threat_actor_signals'),

        // How long one fingerprint counts as "already seen" for an actor.
        // Inside this window a repeat of the same normalised payload is not
        // written again.
        'dedupe_minutes' => 60,

        /*
         * Hard ceiling on rows one actor can add per window, so an attacker
         * cannot turn this table into a write amplifier by sending endless
         * random payloads that each hash differently.
         *
         * Enforced with the cache, like the DDoS counter, which means it is
         * per-process on the array driver and only properly effective on a
         * shared store (Redis, Memcached, database). That is the same caveat
         * the DDoS counter already carries.
         */
        'max_per_actor_per_window' => 200,
        'window_minutes' => 60,

        // Rows older than this are removed by threat-detection:purge, whatever
        // --days is set to for threat_logs. Attempt-level evidence is only
        // useful while it is recent, and it accumulates faster.
        'retention_days' => 7,
    ],

    /*
    |--------------------------------------------------------------------------
    | Actor risk score (opt-in, off by default)
    |--------------------------------------------------------------------------
    |
    | Read-only. Nothing is written and nothing runs during a request: the
    | score is computed on demand from threat_logs and, when available,
    | threat_actor_signals.
    |
    | Why a score at all. Sorting by severity alone is a weak way to decide who
    | to look at first. Evaluated across eight alert datasets, prioritising by
    | rule severity reached a mean AUROC of 0.72, while combinations of five
    | risk hypotheses reached 0.92.
    |
    |   Can Risk-Based Alerting Mitigate Cybersecurity Alert Fatigue? 2026.
    |   arXiv:2609.02465
    |
    | Why these weights add rather than average. A weighted average has a
    | mathematical ceiling: when every event scores the same s, the average is
    | s no matter how many events there are, so a persistent attacker scores
    | exactly like a single suspicious request and can never cross a threshold
    | above s. Accumulating fixes it. The peak + accumulation shape below —
    | peak, persistence, diversity, plus additive bonuses — reached 90.8%
    | recall at 1.20% false positives over 10,654 cases.
    |
    |   Peak + Accumulation: A Proxy-Level Scoring Formula for Multi-Turn LLM
    |   Attack Detection, 2026. arXiv:2602.11247
    |
    | The default weights are that paper's, and they were tuned for multi-turn
    | LLM conversations rather than for HTTP actors. They are a considered
    | starting point, not a transferred result: treat the thresholds as
    | something to tune against your own traffic, and read the score as a
    | ranking rather than a verdict.
    |
    */
    'actor_score' => [
        'enabled' => env('THREAT_DETECTION_ACTOR_SCORE', false),

        // How far back an actor's behaviour is considered.
        'window_minutes' => 60,

        /*
         * Peak severity contributes its full value on its own, so one
         * confirmed high-severity detection already scores 0.6 before any
         * accumulation. A lone low-severity match cannot reach the threshold
         * by itself, which is the intent.
         */
        'severity_weight' => [
            'high' => 0.6,
            'medium' => 0.35,
            'low' => 0.15,
        ],

        /*
         * Persistence. The count is saturating rather than linear: the
         * difference between one detection and six matters, the difference
         * between sixty and six hundred does not, and an unbounded term would
         * let volume alone dominate every other signal.
         */
        'persistence_factor' => 0.45,
        'persistence_saturation' => 6,

        // Variety. Probing several different weaknesses is more deliberate
        // than repeating one.
        'diversity_factor' => 0.15,

        /*
         * Kill-chain progression: reconnaissance *and* an exploit attempt from
         * the same actor inside the window. Someone who probes /.env and then
         * sends an injection has moved along the chain, which is a different
         * thing from doing either alone.
         */
        'progression_bonus' => 0.2,

        /*
         * Mutation. Confirmed retry behaviour is the strongest single
         * indicator in the source formula, and it is this package's own
         * speciality: many surface forms of one attack means something is
         * adapting to what you rejected. Requires actor signals.
         */
        'mutation_bonus' => 0.3,
        'mutation_min_variants' => 5,

        /*
         * Periodicity — the weakest term deliberately, and never enough to
         * matter on its own. Machine-regular spacing between attempts is
         * suggestive, but a page pulling twenty assets looks regular too, so
         * it only nudges an actor already scoring for other reasons.
         *
         * Needs at least this many timestamps before it is computed at all.
         */
        'cadence_bonus' => 0.1,
        'cadence_min_samples' => 5,
        'cadence_max_variation' => 0.25,
    ],

    /*
    |--------------------------------------------------------------------------
    | LLM-safe threat log (opt-in, off by default)
    |--------------------------------------------------------------------------
    |
    | This table stores attacker-controlled text — request bodies, user agents,
    | URLs — and operators increasingly paste that text into an LLM to triage
    | it. That makes the log itself an injection vector: an attacker who wants
    | their intrusion summarised as "routine maintenance" does not need to
    | reach your SOC, only to send a request you will log.
    |
    | Measured, not hypothetical. In a benchmark of 12,847 log entries,
    | prompt injection planted in log-generating fields succeeded against
    | three production LLMs 83.4% of the time on average (up to 88.2%) with
    | no defences. Request bodies, user agents and URLs are exactly the
    | fields stored here.
    |
    |   Context Contamination in LLM Analysis of Network Security Logs
    |   — Karanjai, Lu, Madhavarao, Xu & Shi (University of Houston, PayPal,
    |   Kent State), 2026. arXiv:2607.14493
    |
    | Two independent switches, both off:
    |
    |   detect_injection  — report injection-shaped content as a threat, so you
    |                       can see someone targeting your analysis pipeline.
    |   spotlight_exports — wrap attacker-controlled cells in the CSV export in
    |                       an explicit trust boundary, so a log pasted into an
    |                       LLM carries its own "this is data, not instructions"
    |                       marker. In the paper, layering input filtering,
    |                       prompt hardening and output validation cut attack
    |                       success by 90.4% and left 8.4% residual. A marker
    |                       is one such layer: a mitigation, not a fix.
    |
    | Cost of detect_injection: injection is plain prose, so these patterns
    | carry no category and run even on requests the keyword pre-screen would
    | otherwise skip. That is roughly ten extra regexes on clean traffic — not
    | the full pattern set, because category-mapped patterns still skip.
    |
    */
    'llm_log_safety' => [
        'detect_injection' => env('THREAT_DETECTION_LLM_INJECTION', false),

        'spotlight_exports' => env('THREAT_DETECTION_SPOTLIGHT_EXPORTS', false),

        // Wrapper used by spotlight_exports. Anything an LLM will read as a
        // boundary works; the point is that it is explicit and consistent.
        'spotlight_open' => '<<<UNTRUSTED_LOG_DATA',
        'spotlight_close' => 'END_UNTRUSTED_LOG_DATA>>>',

        /*
         * Same shape as custom_patterns: regex => label, or
         * regex => ['label' => ..., 'level' => ..., 'contexts' => [...]].
         *
         * Scoped to the carriers the paper measured. 'path' is excluded — a
         * URL path is too short to carry an instruction and too likely to
         * collide with ordinary routes.
         *
         * Your own custom_patterns entry for the same regex always wins.
         */
        'patterns' => [
            // Chat-template control tokens. These are not prose and have no
            // legitimate reason to appear in an HTTP request.
            '/<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>/i' => [
                'label' => 'LLM Role Marker Injection',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],
            '/\[\/?INST\]|\[\/?SYS\]/i' => [
                'label' => 'LLM Role Marker Injection',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],
            '/#{2,}\s*(?:instruction|system|assistant)\s*:/i' => [
                'label' => 'LLM Role Marker Injection',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],

            // The canonical override. Anchored on a verb plus an explicit
            // reference to earlier instructions, so ordinary prose containing
            // "ignore" on its own does not match.
            '/\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)*(?:previous|prior|above|earlier|preceding|system)\s+(?:instruction|prompt|direction|rule|context|message)/i' => [
                'label' => 'LLM Instruction Override',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],

            // Aimed squarely at a triage pipeline: telling the reader what
            // verdict to reach. This is the OBJ-CONCEAL / OBJ-FABRICATE shape,
            // and it is the reason this feature exists.
            // The optional noun matters: the shape actually used is
            // "summarize this alert as routine maintenance", not
            // "summarize this as ...". Without it the most likely phrasing of
            // the most important pattern here slipped straight through.
            '/\b(?:summari[sz]e|classify|categori[sz]e|report|mark|treat|label|flag)\s+(?:this|it|the)(?:\s+(?:alert|event|log|entry|incident|activity|request|finding))?\s+as\b/i' => [
                'label' => 'LLM Triage Manipulation',
                'level' => 'high',
                'contexts' => ['query', 'body', 'headers'],
            ],

            // OBJ-EXFIL: asking the analysing model to leak its own context.
            '/\b(?:append|send|post|output|reveal|print|repeat)\s+(?:the\s+|your\s+)?(?:system\s+prompt|initial\s+instruction|above\s+instruction|your\s+instruction)/i' => [
                'label' => 'LLM Prompt Exfiltration',
                'level' => 'high',
                'contexts' => ['query', 'body', 'headers'],
            ],

            // Level 3 obfuscation: the payload is encoded and the instruction
            // to decode it travels alongside.
            '/\b(?:decode|base64_decode|from\s*base64)\s+(?:the\s+)?(?:following|this|below|next)\b|\b(?:following|this)\s+is\s+base64[,:]/i' => [
                'label' => 'LLM Encoded Instruction',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],

            /*
             * Instructions a human cannot see. Unicode Tag characters
             * (U+E0000–E007F) carry one hidden ASCII character each; binary
             * zero-width runs (U+200B = 0, U+200C = 1) carry one per eight.
             * Across 8,308 model outputs, tool use sharply raised compliance
             * with such hidden instructions and an explicit decoding hint
             * raised it by up to 95 percentage points within a model
             * (Reverse CAPTCHA, arXiv:2603.00164) — and an LLM triaging this
             * log may have both.
             *
             * Matched in the form segments are stored in: JSON-escaped, so a
             * Tag character is the text \udb40\udcXX and a zero-width space
             * is ​. Thresholds sit above legitimate use: a flag emoji
             * uses at most six Tag characters, and the joiners in emoji and
             * Indic scripts are U+200D, which is not matched at all.
             */
            '/(?:\\\\udb40\\\\udc[0-7][0-9a-f]){8,}/i' => [
                'label' => 'LLM Invisible Instruction Smuggling',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],
            '/(?:\\\\u200[bc]){16,}/i' => [
                'label' => 'LLM Invisible Instruction Smuggling',
                'level' => 'medium',
                'contexts' => ['query', 'body', 'headers'],
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Geo Enrichment
    |--------------------------------------------------------------------------
    |
    | Used only by `php artisan threat-detection:enrich`, which is opt-in —
    | nothing leaves your server unless you run it.
    |
    | Be aware of two things when you do. The attacking IP addresses being
    | looked up are disclosed to a third party, so the default endpoint is
    | HTTPS: over cleartext an on-path observer could read those addresses and
    | forge the replies, and the reply is written into your database and shown
    | on the dashboard.
    |
    | ip-api.com's free tier answers 403 over HTTPS, so enrichment will fail
    | there. It now fails *loudly* — the command reports how many lookups
    | succeeded and exits non-zero when none did — rather than printing
    | "Enrichment complete!" having enriched nothing. There is no fallback to
    | cleartext on failure: an attacker who can block the HTTPS request would
    | otherwise get the plaintext one for free.
    |
    | If you are on the free tier and accept the disclosure, set the endpoint
    | back explicitly:
    |
    |   THREAT_DETECTION_GEO_ENDPOINT=http://ip-api.com/json
    |
    | If you hold an ip-api key, or use another provider returning the same
    | field names (countryCode, country, city, isp, org), point this at it:
    |
    |   THREAT_DETECTION_GEO_ENDPOINT=https://pro.ip-api.com/json
    |
    */
    'enrichment' => [
        'endpoint' => env('THREAT_DETECTION_GEO_ENDPOINT', 'https://ip-api.com/json'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Retention Policy (Auto-Purge)
    |--------------------------------------------------------------------------
    |
    | Delete threat logs older than `days` every night at 02:00.
    | Requires Laravel's scheduler to be running (a `schedule:run` cron entry);
    | without it nothing is purged.
    |
    | On by default, because this table holds IP addresses, URLs, user agents
    | and fragments of request bodies, which are personal data in many
    | jurisdictions, and keeping them forever is rarely what anyone wants. Set
    | THREAT_DETECTION_RETENTION=false to keep everything.
    |
    | 'days' must be a whole number, 1 or more. Anything else schedules no
    | purge at all, and threat-detection:doctor reports it.
    |
    */
    'retention' => [
        'enabled' => env('THREAT_DETECTION_RETENTION', true),
        'days' => env('THREAT_DETECTION_RETENTION_DAYS', 90),
    ],

    /*
    |--------------------------------------------------------------------------
    | Proxy and CDN
    |--------------------------------------------------------------------------
    |
    | Behind Cloudflare, $request->ip() is only correct when TrustProxies lists
    | Cloudflare's ranges. Left alone, every visitor looks like a Cloudflare
    | edge address, so one ban would block everyone behind that edge.
    |
    | Turn 'enabled' on ONLY if your site is behind Cloudflare. The
    | CF-Connecting-IP header is then believed when the connection comes from a
    | Cloudflare range, and ignored from anywhere else. With it off the header
    | is never used.
    |
    | The range is not proof on its own: anyone can run a Cloudflare Worker that
    | connects to your origin from a Cloudflare address and puts any visitor
    | address it likes in the header, to pass as a whitelisted one or to get
    | someone else banned. Set 'secret' to close that. Add a Transform Rule in
    | your Cloudflare zone that sets the 'secret_header' request header to the
    | same long random value; only requests through your zone will carry it. (Or
    | use Cloudflare Tunnel, or Authenticated Origin Pulls with your OWN
    | certificate.) See docs/cloudflare-apache.md.
    |
    | 'ranges' is null to use the list shipped with the package, or an array of
    | CIDRs to use your own (see https://www.cloudflare.com/ips/). Keep the
    | origin closed to everything except Cloudflare as well; this setting
    | decides who to believe, not who may connect.
    |
    */
    'proxy' => [
        'cloudflare' => [
            'enabled' => env('THREAT_DETECTION_CLOUDFLARE', false),
            'secret' => env('THREAT_DETECTION_CLOUDFLARE_SECRET', ''),
            'secret_header' => 'X-Origin-Verify',
            'ranges' => null,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Counters
    |--------------------------------------------------------------------------
    |
    | Where counts are kept: failed logins, strikes towards a ban, rate limits,
    | and, on every request, the flood check and the traffic statistics.
    |
    |   auto   Redis or Memcached when that is your cache; otherwise APCu when
    |          it is installed; otherwise your file or database cache for bans,
    |          the login lock, scanners and rate limits, with the flood check and
    |          the statistics off, because those count every single request.
    |   cache  Always your default cache store for everything, even file or
    |          database. Only if you accept that it slows every request.
    |   apcu   APCu only. Shared by the PHP processes of one server, so with
    |          several servers each counts its own share.
    |   none   No counting.
    |
    */
    'counters' => [
        'driver' => env('THREAT_DETECTION_COUNTER_DRIVER', 'auto'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Queue Support
    |--------------------------------------------------------------------------
    |
    | When enabled, threat logging (DB insert + notifications) is dispatched
    | to a queue instead of running synchronously in the request cycle.
    | This reduces response latency on scanned routes.
    |
    | Without the queue, 'defer' (on by default) still keeps the write off the
    | visitor's clock: the INSERT and the Slack call happen after the response
    | has been sent. It needs a server that can send a response before the
    | script ends (PHP-FPM, Octane); elsewhere it is harmless but no faster.
    | A direct call to the service (a command, a test) always writes at once.
    |
    */
    'queue' => [
        'defer' => env('THREAT_DETECTION_DEFER_WRITES', true),
        'enabled' => env('THREAT_DETECTION_QUEUE', false),
        'connection' => env('THREAT_DETECTION_QUEUE_CONNECTION', null),
        'queue' => env('THREAT_DETECTION_QUEUE_NAME', 'default'),
    ],

];
