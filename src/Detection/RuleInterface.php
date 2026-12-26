<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

interface RuleInterface
{
    public function getName(): string;

    public function getCategory(): string;

    /**
     * Rule names must be unique: Shield deduplicates feed rules by name.
     *
     * @return array{matched: bool, pattern?: string, score?: int, description?: string, field?: string, snippet?: string}
     */
    public function check(string $value, string $fieldName): array;

    public function isEnabled(): bool;
}
