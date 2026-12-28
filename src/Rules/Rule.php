<?php

namespace Dhanush167\ThreatDetection\Rules;

/**
 * One detection rule: a pattern with an identity.
 *
 * Until now a pattern was a regex keyed to a label, and the label was its only
 * name. Stored rows, exclusions and the dashboard all pointed at that text, so
 * renaming a label silently detached them, and one label could stand for
 * several regexes with nothing to tell them apart.
 *
 * A rule keeps the label as its `name`, so everything that already points at
 * it keeps working, and adds the things that were missing: a permanent `id` to
 * exclude, disable and count by; an explicit `severity`; a `paranoia` level to
 * say how safe the rule is to act on; and a `category` that decides when the
 * pattern is worth trying at all.
 */
final class Rule
{
    public const BUILTIN = 'builtin';

    /** A rule loaded from a file the application added (rules.paths). */
    public const FILE = 'file';

    /** A rule from the custom_patterns config, a regional pack or the prompt-injection pack. */
    public const CUSTOM = 'custom';

    /**
     * @param  array<int, string>|null  $contexts  the segments it applies to; null for all of them
     * @param  array<int, string>  $tags
     */
    public function __construct(
        public readonly int $id,
        public readonly string $name,
        public readonly string $pattern,
        public readonly string $severity,
        public readonly int $paranoia,
        public readonly ?string $category,
        public readonly ?array $contexts,
        public readonly ?string $validator,
        public readonly string $source,
        public readonly bool $enabled = true,
        public readonly array $tags = [],
    ) {}

    public function isBuiltin(): bool
    {
        return $this->source === self::BUILTIN;
    }

    /** The same rule, switched off. */
    public function disabled(): self
    {
        return new self(
            $this->id, $this->name, $this->pattern, $this->severity, $this->paranoia, $this->category,
            $this->contexts, $this->validator, $this->source, false, $this->tags
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'pattern' => $this->pattern,
            'severity' => $this->severity,
            'paranoia' => $this->paranoia,
            'category' => $this->category,
            'contexts' => $this->contexts,
            'validator' => $this->validator,
            'source' => $this->source,
            'enabled' => $this->enabled,
            'tags' => $this->tags,
        ];
    }
}
