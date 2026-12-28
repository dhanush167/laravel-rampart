<?php

namespace Dhanush167\ThreatDetection\Tests\Security;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * A minimal authenticated user for exercising the gates.
 *
 * In a file of its own because PSR-4 resolves a class from its filename: when it
 * was declared at the bottom of a test file it only existed once that file had
 * been loaded, and the tests that used it passed in a full run purely because
 * of alphabetical order.
 */
class TestUser implements Authenticatable
{
    /** An integer by default; a UUID or ULID to exercise applications that key users that way. */
    public int|string $id = 1;

    public function __construct(public bool $isAdmin = false) {}

    public function getAuthIdentifierName()
    {
        return 'id';
    }

    public function getAuthIdentifier()
    {
        return $this->id;
    }

    public function getAuthPassword()
    {
        return '';
    }

    public function getAuthPasswordName()
    {
        return 'password';
    }

    public function getRememberToken()
    {
        return null;
    }

    public function setRememberToken($value) {}

    public function getRememberTokenName()
    {
        return 'remember_token';
    }
}
