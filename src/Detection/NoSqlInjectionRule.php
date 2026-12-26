<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class NoSqlInjectionRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/[{\[,]\s*["\']?\$(?:ne|gt|gte|lt|lte|regex|nin|exists|where|in|all|elemMatch|not|or|and|nor)\b/i' => 55,
        '/\b(?:db\.\w+|collection)\.find\s*\(\s*\{[^}]{0,120}\$/i' => 55,
        '/\$(?:where|ne|gt|gte|lt|lte|regex|nin|exists|function|jsonSchema|expr|elemMatch|type|in|all|size|mod|not|or|and|nor|text|comment|meta)\b/' => 45,
        '/\b(?:Map\.prototype|__proto__|constructor\s*\[)/i' => 45,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'nosql_injection';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'injection';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential NoSQL injection operator');
    }
}
