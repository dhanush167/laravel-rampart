<?php

namespace Dhanush167\ThreatDetection\Http\Controllers;

use Illuminate\Routing\Controller;
use Symfony\Component\HttpFoundation\BinaryFileResponse;

/**
 * Serves the two scripts the dashboard needs, from the package, so the page
 * loads nothing from a third party.
 *
 * The URL carries a short name, not a file name. A path ending in `.js` is
 * treated as a static file by PHP's built-in server and by the common nginx
 * rule `location ~* \.js$ { try_files $uri =404; }`, which answers 404 for a
 * file that is not on disk without ever reaching Laravel. With no extension
 * there is nothing for such a rule to match.
 *
 * A fixed map rather than a directory lookup: a name that is not a key here is
 * a 404 before any path is built from it.
 */
class AssetController extends Controller
{
    /** @var array<string, string> URL name => file in resources/dist */
    public const FILES = [
        'alpine' => 'alpine.min.js',
        'chart' => 'chart.umd.min.js',
    ];

    public function show(string $name): BinaryFileResponse
    {
        abort_unless(array_key_exists($name, self::FILES), 404);

        $response = response()->file(self::path(self::FILES[$name]), [
            'Content-Type' => 'text/javascript; charset=utf-8',
            'X-Content-Type-Options' => 'nosniff',
        ]);

        // The URL carries a digest of the file, so it can be kept for good.
        // `private` because the route sits behind the dashboard's gate, and set
        // here because BinaryFileResponse marks itself `public` on construction,
        // which a Cache-Control header passed in would not override.
        $response->setPrivate();
        $response->setMaxAge(31536000);
        $response->headers->addCacheControlDirective('immutable');

        return $response;
    }

    /** The URL the page should use for a bundled script. */
    public static function url(string $name): string
    {
        return route('threat-detection.asset', [
            'name' => $name,
            'v' => substr((string) md5_file(self::path(self::FILES[$name])), 0, 12),
        ]);
    }

    private static function path(string $file): string
    {
        return __DIR__ . '/../../../resources/dist/' . $file;
    }
}
