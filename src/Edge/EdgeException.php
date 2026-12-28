<?php

namespace Dhanush167\ThreatDetection\Edge;

/** The edge service refused, failed, or answered something unexpected. The message is safe to log: it never holds the token. */
final class EdgeException extends \RuntimeException
{
    /** @param  bool  $busy  Cloudflare allows one bulk operation at a time and one was still running: try again later, it is not a failure */
    public function __construct(string $message, public readonly bool $busy = false)
    {
        parent::__construct($message);
    }
}
