<?php

namespace Dhanush167\ThreatDetection\Detection;

/**
 * Names the scanners, crawlers and automation a User-Agent belongs to.
 *
 * Returns [label, level, 'user-agent'] tuples, the same shape the pattern
 * matcher produces, so the caller treats them alike. A browser that matches no
 * known name returns at once, which is what keeps this off the hot path.
 */
class UserAgentClassifier
{
    /**
     * @var ?array<string, array{label: string, level: string}>
     */
    private static ?array $cachedScanners = null;

    /**
     * @var ?array<string, array{label: string, level: string}>
     */
    private static ?array $cachedBots = null;

    /**
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    public function classify(string $userAgent): array
    {
        $userAgentLower = strtolower($userAgent);

        /*
         * A user agent claiming to be a browser is checked against the
         * same list as one that does not.
         *
         * This used to short-circuit on "mozilla/" plus "gecko" and then
         * compare against ten hard-coded names — the AI crawlers — before
         * giving up. Every other scanner was skipped, so "Mozilla/5.0 (X11;
         * Linux) Gecko/20100101 sqlmap/1.7.2" was not reported as sqlmap while
         * the bare "sqlmap/1.7.2" was. The list existed precisely to catch
         * agents that embed Mozilla; it just held the wrong ten.
         *
         * The cheap path is kept, because it is what stops every ordinary
         * request paying for the full scan — but the thing it now tests is
         * whether the agent matches *any* known scanner or bot, which is the
         * same question the full scan asks. A browser matches none of them and
         * still returns immediately.
         */
        if (str_contains($userAgentLower, 'mozilla/') && str_contains($userAgentLower, 'gecko')) {
            if (!$this->matchesAnyKnownAgent($userAgentLower)) {
                return [];
            }
        }

        return $this->fullUserAgentScan($userAgentLower, $userAgent);
    }

    /**
     * Whether the agent contains any name the scanner or bot lists know about.
     *
     * Used by the browser fast path so it asks the same question the full scan
     * does, rather than a ten-name approximation of it.
     */
    private function matchesAnyKnownAgent(string $userAgentLower): bool
    {
        [$scanners, $bots] = $this->lists();

        foreach ($scanners as $pattern => $info) {
            if (str_contains($userAgentLower, $pattern)) {
                return true;
            }
        }

        foreach ($bots as $pattern => $info) {
            if (str_contains($userAgentLower, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    private function fullUserAgentScan(string $userAgentLower, string $userAgent): array
    {
        $threats = [];

        [$scanners, $bots] = $this->lists();

        foreach ($scanners as $pattern => $info) {
            if (str_contains($userAgentLower, $pattern)) {
                $threats[] = [$info['label'], $info['level'], 'user-agent'];
            }
        }

        foreach ($bots as $pattern => $info) {
            if (str_contains($userAgentLower, $pattern)) {
                $threats[] = [$info['label'], $info['level'], 'user-agent'];
            }
        }

        if (empty($userAgent) || $userAgent === 'N/A' || $userAgent === '-') {
            $threats[] = ['Empty User Agent', 'low', 'user-agent'];
        }

        return $threats;
    }

    /** Build the scanner and bot lists once per process. */
    /**
     * The two lists, built on first use.
     *
     * @return array{0: array<string, array{label: string, level: string}>, 1: array<string, array{label: string, level: string}>}
     */
    private function lists(): array
    {
        $this->primeUserAgentLists();

        return [self::$cachedScanners ?? [], self::$cachedBots ?? []];
    }

    private function primeUserAgentLists(): void
    {
        if (self::$cachedScanners === null) {
            self::$cachedScanners = [
                // Existing scanners
                'sqlmap' => ['label' => 'SQLMap Scanner', 'level' => 'high'],
                'nikto' => ['label' => 'Nikto Scanner', 'level' => 'high'],
                'nmap' => ['label' => 'Nmap Scanner', 'level' => 'high'],
                'acunetix' => ['label' => 'Acunetix Scanner', 'level' => 'high'],
                'wpscan' => ['label' => 'WPScan Tool', 'level' => 'medium'],
                'nessus' => ['label' => 'Nessus Scanner', 'level' => 'high'],
                'openvas' => ['label' => 'OpenVAS Scanner', 'level' => 'high'],
                'nuclei' => ['label' => 'Nuclei Scanner', 'level' => 'high'],
                'burp' => ['label' => 'Burp Suite', 'level' => 'medium'],
                // 'owasp zap'/'zaproxy' rather than bare 'zap' — avoids matching
                // legitimate integration UAs such as "Zapier".
                'owasp zap' => ['label' => 'OWASP ZAP', 'level' => 'medium'],
                'zaproxy' => ['label' => 'OWASP ZAP', 'level' => 'medium'],
                'metasploit' => ['label' => 'Metasploit', 'level' => 'high'],
                'w3af' => ['label' => 'W3AF Scanner', 'level' => 'high'],
                'havij' => ['label' => 'Havij SQLi Tool', 'level' => 'high'],
                'dirbuster' => ['label' => 'DirBuster', 'level' => 'medium'],
                'gobuster' => ['label' => 'GoBuster', 'level' => 'medium'],

                // Phase 3: Additional security scanners
                'arachni' => ['label' => 'Arachni Scanner', 'level' => 'high'],
                'netsparker' => ['label' => 'Netsparker Scanner', 'level' => 'high'],
                'qualys' => ['label' => 'Qualys Scanner', 'level' => 'high'],
                'skipfish' => ['label' => 'Skipfish Scanner', 'level' => 'high'],
                'vega/' => ['label' => 'Vega Scanner', 'level' => 'high'],
                'wapiti' => ['label' => 'Wapiti Scanner', 'level' => 'high'],
                'joomscan' => ['label' => 'JoomScan Scanner', 'level' => 'high'],
                'droopescan' => ['label' => 'DroopeScan Scanner', 'level' => 'high'],
                'commix' => ['label' => 'Commix Tool', 'level' => 'high'],
                'xsstrike' => ['label' => 'XSStrike Tool', 'level' => 'high'],
                'dalfox' => ['label' => 'Dalfox XSS Scanner', 'level' => 'high'],
                'feroxbuster' => ['label' => 'FeroxBuster', 'level' => 'high'],
                'ffuf' => ['label' => 'FFUF Fuzzer', 'level' => 'high'],
                'httpx' => ['label' => 'HTTPX Scanner', 'level' => 'medium'],
                'subfinder' => ['label' => 'Subfinder Tool', 'level' => 'medium'],
                'katana' => ['label' => 'Katana Crawler', 'level' => 'medium'],
                'jaeles' => ['label' => 'Jaeles Scanner', 'level' => 'high'],
            ];
        }

        if (self::$cachedBots === null) {
            self::$cachedBots = [
                // Existing bots
                'masscan' => ['label' => 'MassScan Tool', 'level' => 'high'],
                'zgrab' => ['label' => 'ZGrab Scanner', 'level' => 'high'],
                'shodan' => ['label' => 'Shodan Bot', 'level' => 'medium'],
                'censys' => ['label' => 'Censys Bot', 'level' => 'medium'],
                'python-requests' => ['label' => 'Python Script', 'level' => 'low'],
                'curl/' => ['label' => 'cURL Command', 'level' => 'low'],
                'wget/' => ['label' => 'wget Command', 'level' => 'low'],
                'go-http-client' => ['label' => 'Go HTTP Client', 'level' => 'low'],

                // Phase 3: Aggressive/abusive crawlers
                'ahrefsbot' => ['label' => 'Ahrefs Bot', 'level' => 'low'],
                'semrushbot' => ['label' => 'SEMRush Bot', 'level' => 'low'],
                'mj12bot' => ['label' => 'Majestic Bot', 'level' => 'low'],
                'dotbot' => ['label' => 'DotBot Crawler', 'level' => 'low'],
                'petalbot' => ['label' => 'PetalBot Crawler', 'level' => 'low'],

                // Phase 3: AI scrapers
                'gptbot' => ['label' => 'GPTBot AI Scraper', 'level' => 'low'],
                'chatgpt-user' => ['label' => 'ChatGPT User Agent', 'level' => 'low'],
                'claudebot' => ['label' => 'ClaudeBot AI Scraper', 'level' => 'low'],
                'anthropic-ai' => ['label' => 'Anthropic AI Bot', 'level' => 'low'],
                'bytespider' => ['label' => 'ByteSpider Crawler', 'level' => 'low'],
                'cohere-ai' => ['label' => 'Cohere AI Bot', 'level' => 'low'],
                'ccbot' => ['label' => 'Common Crawl Bot', 'level' => 'low'],

                // Phase 3: Headless browsers / automation
                'headlesschrome' => ['label' => 'Headless Chrome', 'level' => 'medium'],
                'phantomjs' => ['label' => 'PhantomJS Browser', 'level' => 'medium'],
                'selenium' => ['label' => 'Selenium WebDriver', 'level' => 'medium'],
                'puppeteer' => ['label' => 'Puppeteer Automation', 'level' => 'medium'],
                'playwright' => ['label' => 'Playwright Automation', 'level' => 'medium'],
            ];
        }
    }

    /** Drop the lists built for this process, so a changed list takes effect. */
    public static function flushCaches(): void
    {
        self::$cachedScanners = null;
        self::$cachedBots = null;
    }
}
