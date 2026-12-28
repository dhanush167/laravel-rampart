<?php

namespace Dhanush167\ThreatDetection\Support;

/**
 * Whether a request path is one an operator named, the way the router sees it.
 *
 * Laravel routes on the *decoded* path while `$request->path()` is the path as
 * the client sent it, so `/%6Cogin` reaches the login route without looking like
 * `login`. A protection that compares only what was sent is switched off by
 * encoding one letter. Lists that switch a protection *on* (the login paths, a
 * rate limit's paths, enforce_paths) are therefore matched in both spellings.
 *
 * Lists that switch one *off* (skip_paths, monitor_paths) must not use this:
 * they compare the raw path alone, so an encoding can add protection and never
 * remove it.
 */
final class PathMatcher
{
    /**
     * @param  iterable<mixed>  $patterns  fnmatch patterns; anything that is not a non-empty string is ignored
     */
    public static function matches(iterable $patterns, string $uri): bool
    {
        $uri = ltrim($uri, '/');
        $spellings = array_unique([$uri, ltrim(rawurldecode($uri), '/')]);

        foreach ($patterns as $pattern) {
            if (!is_string($pattern) || $pattern === '') {
                continue;
            }

            foreach ($spellings as $spelling) {
                if (fnmatch(ltrim($pattern, '/'), $spelling)) {
                    return true;
                }
            }
        }

        return false;
    }
}
