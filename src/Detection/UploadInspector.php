<?php

namespace Dhanush167\ThreatDetection\Detection;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\File\UploadedFile;

/**
 * Looks at what is being uploaded, not at the form fields around it.
 *
 * File parts were removed from the scanned body and never looked at, so the
 * most direct way to put code on a server went through unread: a PHP file sent
 * as "avatar.jpg", or as "avatar.php.jpg" for the Apache setups that run a file
 * by any extension in its name.
 *
 * Four checks, each cheap and each about a file that is an attack in its own
 * right rather than one that merely looks unusual:
 *
 *  - an executable extension, or an executable word anywhere in the name;
 *  - PHP code in the first bytes, whatever the file is called;
 *  - a script inside an SVG, which browsers run when it is served inline;
 *  - nothing else. Content type is client-supplied and size is policy.
 *
 * The client's file path is not checked: PHP keeps only the last component of
 * an uploaded file's name before the application sees it.
 */
class UploadInspector
{
    /** Extensions a web server may execute. A hit is high severity. */
    private const WEB_EXECUTABLE = [
        'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'phtml', 'pht', 'phps', 'phar', 'pgif',
        'shtml', 'shtm', 'stm', 'asp', 'aspx', 'ascx', 'ashx', 'asmx', 'asa', 'jsp', 'jspx', 'jsw', 'jsv',
        'cgi', 'htaccess', 'htpasswd',
    ];

    /** Executable on a user's machine rather than the server. A hit is medium severity. */
    private const PROGRAM = [
        'exe', 'dll', 'com', 'scr', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'vbe',
    ];

    /** Names that configure the server, whatever their extension. */
    private const SERVER_CONFIG = ['.htaccess', '.user.ini', 'web.config', '.htpasswd'];

    /**
     * @return array{findings: array<int, array{0: string, 1: string, 2: string}>, files: array<int, array<string, mixed>>}
     *                                                                                                                      the findings, and a description of each file that raised one
     */
    public function inspect(Request $request): array
    {
        if (!config('threat-detection.uploads.enabled', true)) {
            return ['findings' => [], 'files' => []];
        }

        $findings = [];
        $described = [];

        foreach ($this->flatten($request->allFiles()) as $file) {
            $hits = $this->check($file);

            if ($hits === []) {
                continue;
            }

            foreach ($hits as $hit) {
                $findings[] = [$hit[0], $hit[1], 'upload'];
            }

            $described[] = [
                'name' => mb_substr($file->getClientOriginalName(), 0, 120),
                'size' => $file->getSize(),
                'declared' => $file->getClientMimeType(),
            ];
        }

        return ['findings' => $this->unique($findings), 'files' => array_slice($described, 0, 5)];
    }

    /**
     * @return array<int, array{0: string, 1: string}> label and level
     */
    private function check(UploadedFile $file): array
    {
        $hits = [];
        $original = strtolower(trim($file->getClientOriginalName()));

        // The name as typed, and the name as a Windows or IIS server reads it:
        // trailing dots and spaces are dropped (shell.php. is shell.php), and
        // anything after ";" (shell.asp;.jpg), ":" (shell.php::$DATA) or a NUL
        // is ignored. Each variant is checked; a hit in either counts.
        $variants = array_unique([
            $original,
            rtrim((string) preg_replace('/[;:\0].*$/s', '', $original), '. '),
        ]);

        foreach ($variants as $name) {
            foreach ($this->checkName($name) as $hit) {
                $hits[$hit[0]] = $hit;
            }
        }

        $hits = array_values($hits);

        $head = $this->head($file);

        if ($head === '') {
            return $hits;
        }

        if (preg_match('/<\?php\b|<\?=|<\?(?=\s)/i', $head) === 1) {
            $hits[] = ['PHP Code in Upload', 'high'];
        }

        $isSvg = preg_match('/\.svgz?$/', $original) === 1 || stripos($head, '<svg') !== false;

        if ($isSvg && preg_match('/<script\b|\bon[a-z]+\s*=\s*["\']|javascript\s*:|<foreignObject\b/i', $head) === 1) {
            $hits[] = ['SVG Script Upload', 'high'];
        }

        return $hits;
    }

    /**
     * @return array<int, array{0: string, 1: string}>
     */
    private function checkName(string $name): array
    {
        $hits = [];
        $parts = explode('.', ltrim($name, '.'));
        $extension = count($parts) > 1 ? end($parts) : '';
        $inner = count($parts) > 2 ? array_slice($parts, 1, -1) : [];

        if (in_array($name, self::SERVER_CONFIG, true)) {
            $hits[] = ['Executable Upload (server configuration file)', 'high'];
        } elseif (in_array($extension, self::WEB_EXECUTABLE, true)) {
            $hits[] = ['Executable Upload', 'high'];
        } elseif (in_array($extension, self::PROGRAM, true)) {
            $hits[] = ['Executable Upload (program)', 'medium'];
        }

        // shell.php.jpg: harmless under a sane config, a web shell under the
        // AddHandler setups that match any extension in the name.
        if (array_intersect($inner, self::WEB_EXECUTABLE) !== []) {
            $hits[] = ['Double Extension Upload', 'high'];
        }

        return $hits;
    }

    /** The first bytes of the file, or nothing when it cannot be read. */
    private function head(UploadedFile $file): string
    {
        if (!$file->isValid()) {
            return '';
        }

        $path = $file->getPathname();

        if ($path === '' || !is_readable($path)) {
            return '';
        }

        $bytes = max(1024, (int) config('threat-detection.uploads.scan_bytes', 65536));

        return (string) @file_get_contents($path, false, null, 0, $bytes);
    }

    /**
     * @param  array<mixed>  $files
     * @return array<int, UploadedFile>
     */
    private function flatten(array $files): array
    {
        $flat = [];

        foreach ($files as $file) {
            if ($file instanceof UploadedFile) {
                $flat[] = $file;
            } elseif (is_array($file)) {
                $flat = array_merge($flat, $this->flatten($file));
            }

            if (count($flat) >= 50) {
                break;
            }
        }

        return $flat;
    }

    /**
     * @param  array<int, array{0: string, 1: string, 2: string}>  $findings
     * @return array<int, array{0: string, 1: string, 2: string}>
     */
    private function unique(array $findings): array
    {
        $seen = [];

        foreach ($findings as $finding) {
            $seen[$finding[0]] ??= $finding;
        }

        return array_values($seen);
    }
}
