<?php

namespace Dhanush167\ThreatDetection\Support;

use Illuminate\Http\Request;

/**
 * Whether a request may have been sent by a visitor's browser on behalf of
 * somebody else's page.
 *
 * A page can make every visitor's browser request any address on any site: an
 * image, a frame, a prefetch, a no-cors fetch. The request then comes from the
 * visitor, who did nothing, so what it contains must not be held against them.
 * Browsers say so in the Fetch Metadata headers, which a page cannot set or
 * remove. Anything that is not a browser can send whatever it likes there, so
 * this says how to count a request and never that it is harmless.
 *
 * Opening a page from a link on another site is not included. It replaces what
 * the visitor is looking at, so it cannot be repeated behind their back, and it
 * is also how they arrive from a search engine or return from a payment page.
 */
final class CrossSite
{
    public static function embedded(Request $request): bool
    {
        if (self::header($request, 'Sec-Fetch-Site') !== 'cross-site') {
            return false;
        }

        // A prefetch is marked as a navigation, and nobody sees it happen.
        if (str_contains(self::header($request, 'Sec-Purpose') . self::header($request, 'Purpose'), 'prefetch')) {
            return true;
        }

        return self::header($request, 'Sec-Fetch-Mode') !== 'navigate' || self::header($request, 'Sec-Fetch-Dest') !== 'document';
    }

    private static function header(Request $request, string $name): string
    {
        return strtolower(trim((string) $request->headers->get($name)));
    }
}
