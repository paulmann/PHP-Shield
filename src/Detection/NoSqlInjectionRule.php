<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class NoSqlInjectionRule extends AbstractRule
{
    public function getName(): string
    {
        return 'nosql_injection';
    }

    public function getCategory(): string
    {
        return 'injection';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/\$(?:where|ne|gt|gte|lt|lte|regex|nin|exists|function|jsonSchema|expr|elemMatch|type|in|all|size|mod|not|or|and|nor|text|comment|meta)\b/' => 45,
            '/[{\[,]\s*["\']?\$(?:ne|gt|gte|lt|lte|regex|nin|exists|where|in|all|elemMatch|not|or|and|nor)\b/i' => 55,
            '/\b(?:Map\.prototype|__proto__|constructor\s*\[)\b/i' => 45,
            '/\b(?:db\.\w+|collection)\.find\s*\(\s*\{[^}]{0,120}\$/i' => 55,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential NoSQL injection operator');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
