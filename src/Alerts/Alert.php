<?php

namespace Dhanush167\ThreatDetection\Alerts;

/**
 * Something worth telling a person about.
 *
 * Deliberately small and made only of text the package wrote or an address: no
 * payload, no username, no URL query string. An alert goes to a third party (a
 * chat service, a mail server, a webhook) that the application's own privacy
 * rules do not reach, so it carries what is needed to decide whether to look,
 * and a reference to look it up with.
 */
final class Alert
{
    /** Lowest to highest. `info` is for a digest. */
    public const SEVERITIES = ['info' => 0, 'low' => 1, 'medium' => 2, 'high' => 3];

    /** What kinds there are, for `alerts.on`. */
    public const TYPES = ['ban', 'abuse', 'detection', 'digest'];

    /**
     * @param  string  $type  ban, abuse, detection or digest
     * @param  string  $severity  info, low, medium or high
     * @param  array<string, string>  $fields  label => value, as short text
     * @param  string|null  $key  what repeats of this alert are grouped by for throttling; the type when null
     */
    public function __construct(
        public readonly string $type,
        public readonly string $severity,
        public readonly string $title,
        public readonly string $summary,
        public readonly array $fields = [],
        public readonly ?string $key = null,
        public readonly ?int $at = null,
    ) {}

    public function rank(): int
    {
        return self::SEVERITIES[$this->severity] ?? 0;
    }

    public function throttleKey(): string
    {
        return $this->key ?? $this->type;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'type' => $this->type,
            'severity' => $this->severity,
            'title' => $this->title,
            'summary' => $this->summary,
            'fields' => $this->fields,
            'key' => $this->key,
            'at' => $this->at ?? now()->getTimestamp(),
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['type'] ?? 'detection'),
            (string) ($data['severity'] ?? 'low'),
            (string) ($data['title'] ?? ''),
            (string) ($data['summary'] ?? ''),
            array_map('strval', (array) ($data['fields'] ?? [])),
            isset($data['key']) ? (string) $data['key'] : null,
            isset($data['at']) ? (int) $data['at'] : null,
        );
    }
}
