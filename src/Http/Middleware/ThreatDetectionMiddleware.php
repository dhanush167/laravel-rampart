<?php

namespace Dhanush167\ThreatDetection\Http\Middleware;

use Closure;
use Dhanush167\ThreatDetection\Firewall\Posture;
use Dhanush167\ThreatDetection\Services\ProbeDetectorService;
use Dhanush167\ThreatDetection\Services\ThreatDetectionService;
use Dhanush167\ThreatDetection\Support\LogsQuietly;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

class ThreatDetectionMiddleware
{
    use LogsQuietly;

    protected ThreatDetectionService $detector;

    protected ProbeDetectorService $probeDetector;

    public function __construct(ThreatDetectionService $detector, ProbeDetectorService $probeDetector)
    {
        $this->detector = $detector;
        $this->probeDetector = $probeDetector;
    }

    /**
     * Inspect the request, then hand it on — once.
     *
     * $next is called in exactly one place, outside the try. The early exits
     * used to return $next($request) from inside it, so when the application
     * threw on one of those paths the catch took its exception for a
     * detection failure and called $next($request) a second time: the
     * controller ran twice. Only the inspection is guarded; what the
     * application does is its own.
     */
    public function handle(Request $request, Closure $next): Response
    {
        // The firewall already looked at this request: it does not need looking at twice.
        if ($request->attributes->get('threat-detection:screened') === 'firewall') {
            return $next($request);
        }

        $request->attributes->set('threat-detection:screened', 'passive');

        try {
            $this->inspect($request);
        } catch (\Throwable $e) {
            // Guarded: if the log cannot be written, logging here would throw
            // out of this catch and fail the request — the one thing this
            // middleware must never do.
            self::logQuietly('error', 'ThreatDetectionMiddleware Error: ' . $e->getMessage());
        }

        return $next($request);
    }

    protected function inspect(Request $request): void
    {
        if (!$this->detectionEnabled()) {
            return;
        }

        $ip = $this->detector->clientIp($request);
        if ($this->detector->isWhitelisted($ip)) {
            return;
        }

        $uri = ltrim($request->path(), '/');

        if (!$this->inOnlyPaths($uri) || $this->isSkipped($uri)) {
            return;
        }

        $this->analyse($request, $uri);
    }

    /** Detection switched on, and for this environment. */
    protected function detectionEnabled(): bool
    {
        return Posture::detectionEnabled();
    }

    /**
     * Whitelist mode: if only_paths is configured, only what matches is scanned.
     *
     * The router matches the decoded path, so a scoped route is still
     * in scope when its path arrives percent-encoded: either spelling
     * brings it in. The lists that narrow scanning compare the raw path only,
     * so an encoding can widen what is scanned and never narrow it.
     */
    protected function inOnlyPaths(string $uri): bool
    {
        $onlyPaths = config('threat-detection.only_paths', []);

        if (empty($onlyPaths)) {
            return true;
        }

        $spellings = array_unique([$uri, rawurldecode($uri)]);

        foreach ($onlyPaths as $onlyPath) {
            foreach ($spellings as $spelling) {
                if (fnmatch($onlyPath, $spelling)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Blacklist mode: paths matching skip_paths are never scanned. */
    protected function isSkipped(string $uri): bool
    {
        foreach (config('threat-detection.skip_paths', []) as $skip) {
            if (fnmatch($skip, $uri)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Mark the request, look for probes, and scan it.
     */
    protected function analyse(Request $request, string $uri): void
    {
        // Auth paths get relaxed PII detection
        $isAuthPath = false;
        foreach (config('threat-detection.auth_paths', []) as $authPath) {
            if (fnmatch($authPath, $uri)) {
                $isAuthPath = true;
                break;
            }
        }

        if ($isAuthPath) {
            $request->attributes->set('threat-detection:auth-path', true);
        }

        foreach (config('threat-detection.content_paths', []) as $contentPath) {
            if (fnmatch($contentPath, $uri)) {
                $request->attributes->set('threat-detection:content-path', true);
                break;
            }
        }

        // Probe detection: check if URI matches known vulnerable paths
        $probeResult = $this->probeDetector->detect($request->path());

        // The AI pack assumes the app does not serve these paths. When it
        // does — a tags API at /api/tags, a chat widget at /api/chat —
        // the request is the app's own traffic, not a hunt for Ollama.
        if (($probeResult['pack'] ?? null) === ProbeDetectorService::AI_PACK && $this->applicationServes($request)) {
            $probeResult = null;
        }

        if ($probeResult) {
            $request->attributes->set('threat-detection:probe', $probeResult);
        }

        if (config('threat-detection.queue.defer', true)) {
            $request->attributes->set('threat-detection:defer', true);
        }

        $this->detector->detectAndLogFromRequest($request);
    }

    /**
     * Does a real route serve this path?
     *
     * A fallback route answers every path, and so does a catch-all made of a
     * single parameter (an SPA's `{any}`); neither says this path is real, and
     * those are exactly the setups where the pack does its work. A path that
     * exists under another method is the app's own: the verb differs, the
     * endpoint does not.
     *
     * Asked only for an AI-pack hit, which ordinary traffic rarely produces,
     * and matched against the route table without dispatching anything.
     */
    private function applicationServes(Request $request): bool
    {
        try {
            $route = app('router')->getRoutes()->match($request);
        } catch (MethodNotAllowedHttpException) {
            return true;
        } catch (NotFoundHttpException) {
            return false;
        } catch (\Throwable) {
            // Anything else — an app route that cannot compile, say — must
            // not reach the outer catch, which would skip detection for the
            // whole request. Unknown is treated as unserved: logging a probe
            // the app might serve beats losing the request's evidence.
            return false;
        }

        if ($route->isFallback) {
            return false;
        }

        return !preg_match('#^\{[^/{}]+\??\}$#', trim($route->uri(), '/'));
    }
}
