<?php

namespace Dhanush167\ThreatDetection\Detection;

/**
 * A request, read for scanning.
 *
 * `segments` is what the patterns are matched against: one JSON string per
 * place data can arrive (path, query, body, headers) plus the raw encoded form.
 * `data` is the structured array behind the query, body and headers segments,
 * kept so the stored payload can be built from a *redacted copy* of it.
 * Redacting the encoded JSON with a regex was the first attempt and it was
 * wrong: it only recognised string values, and exhausted the PCRE JIT stack on
 * large inputs. Masking the array before encoding covers every value type and
 * nesting depth with no regex to get wrong.
 */
final class RequestPayload
{
    /**
     * @param  array<string, string>  $segments
     * @param  array<string, array<mixed>>  $data
     * @param  array<int, string>  $truncated  segments the builder could only read part of
     *                                         (a body larger than it will buffer), by name
     */
    public function __construct(
        public readonly array $segments,
        public readonly array $data,
        public readonly array $truncated = [],
    ) {}
}
