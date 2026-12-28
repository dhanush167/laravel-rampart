<?php

namespace Dhanush167\ThreatDetection\Tests\Support;

use Illuminate\Foundation\Auth\User;

/** A real Eloquent user, for the test that logs in through Laravel's own guard. */
class TestAuthUser extends User
{
    protected $table = 'users';

    protected $guarded = [];

    public $timestamps = false;
}
