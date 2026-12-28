<?php

/*
 * Whether the package sees APCu, decided by the test and not by the machine.
 *
 * With APCu enabled for the CLI (as on GitHub Actions) `auto` counts in it, so a
 * test of what happens without it passed on one machine and failed on another.
 * It is off unless a test turns it on. Defined in the store's own namespace, so
 * PHP resolves the call in ApcuCounterStore::available() here first.
 */

namespace Dhanush167\ThreatDetection\Counters;

final class ApcuSwitch
{
    public static bool $on = false;
}

function apcu_enabled(): bool
{
    return ApcuSwitch::$on && \apcu_enabled();
}
