<?php

namespace Dhanush167\ThreatDetection\Http\Controllers;

use Illuminate\Http\Response;
use Illuminate\Routing\Controller;

class DashboardController extends Controller
{
    public function index(): Response
    {
        $response = response()->view('threat-detection::dashboard', [
            // The dashboard talks to its own copy of the endpoints, mounted under
            // its path in the `web` group, so the cookie that opened the page
            // also authenticates what the page asks for.
            'apiPrefix' => '/' . trim((string) config('threat-detection.dashboard.path', 'threat-detection'), '/') . '/api',
        ]);

        if (config('threat-detection.dashboard.security_headers', true)) {
            $response->withHeaders($this->securityHeaders());
        }

        return $response;
    }

    /**
     * This page renders collected attack data — payloads, URLs and user agents
     * supplied by attackers — to an authenticated administrator. Sent as real
     * headers rather than a <meta> tag because frame-ancestors is ignored in
     * meta.
     *
     * Every source is the page's own origin: the scripts are served by this
     * package, so no third-party host is allowed. 'unsafe-inline' and
     * 'unsafe-eval' remain because the standard build of Alpine 3 compiles its
     * expressions with the Function constructor, and the dashboard's component
     * is an inline script. The clause that earns its keep is connect-src
     * 'self': whatever ran on the page, it could not post this application's
     * threat data to another origin.
     *
     * Set dashboard.security_headers to false if you have published and
     * customised the view to load assets from elsewhere.
     *
     * @return array<string, string>
     */
    protected function securityHeaders(): array
    {
        $csp = implode('; ', [
            "default-src 'self'",
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data:",
            "font-src 'self' data:",
            "connect-src 'self'",
            "form-action 'self'",
            "base-uri 'self'",
            "frame-ancestors 'none'",
        ]);

        return [
            'Content-Security-Policy' => $csp,
            'X-Frame-Options' => 'DENY',
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'no-referrer',
        ];
    }
}
