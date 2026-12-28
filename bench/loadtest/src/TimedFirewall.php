<?php

namespace Dhanush167\ThreatDetection\Bench;

use Closure;
use Dhanush167\ThreatDetection\Http\Middleware\FirewallMiddleware;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * FirewallMiddleware, timed. The time the application itself takes (everything
 * after $next) is taken out, so the header is the firewall's own cost to the
 * request, in microseconds. Work deferred until after the response is not in it,
 * because the visitor does not wait for it.
 */
final class TimedFirewall
{
    public function handle(Request $request, Closure $next): Response
    {
        $inner = 0;
        $start = hrtime(true);

        $response = app(FirewallMiddleware::class)->handle($request, function (Request $request) use ($next, &$inner) {
            $at = hrtime(true);
            $response = $next($request);
            $inner = hrtime(true) - $at;

            return $response;
        });

        $response->headers->set('X-Firewall-Cost-Us', (string) intdiv(hrtime(true) - $start - $inner, 1000));

        return $response;
    }
}
