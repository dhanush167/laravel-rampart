<?php

namespace Dhanush167\ThreatDetection\Support;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/**
 * The key of a signed-in user, in the one shape the tables can hold.
 *
 * It is an integer for most applications and a string for those that key users
 * by UUID or ULID, so `user_id` and `created_by_user_id` are string columns
 * and anything else (an object, a float, an empty or oversized string) is
 * dropped rather than allowed to fail the insert. Who was signed in is
 * metadata on a detection; it must never cost the detection.
 */
final class UserKey
{
    /** Width of the user_id columns in the shipped migrations. */
    public const MAX_LENGTH = 64;

    public static function from(mixed $id): int|string|null
    {
        if (is_int($id)) {
            return $id;
        }

        if (is_string($id) && $id !== '' && strlen($id) <= self::MAX_LENGTH) {
            return $id;
        }

        return null;
    }

    /**
     * Who was signed in, asked once the application has answered.
     *
     * The global firewall runs before the session is started, so while it decides
     * it cannot know. Afterwards the request does. This only reads what is there
     * already: it never loads a user from the database, and never signs one in
     * from a "remember me" cookie.
     */
    public static function afterResponse(Request $request): int|string|null
    {
        if (Auth::hasResolvedGuards() && Auth::guard()->hasUser()) {
            return self::from(Auth::guard()->id());
        }

        // Each session guard keeps the key under its own name, and an application
        // can have more than one (customers and administrators).
        foreach ($request->hasSession() ? $request->session()->all() : [] as $name => $id) {
            if (preg_match('/^login_.+_[0-9a-f]{40}$/', (string) $name) === 1) {
                return self::from($id);
            }
        }

        return null;
    }
}
