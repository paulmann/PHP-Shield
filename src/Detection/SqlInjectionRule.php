<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SqlInjectionRule extends AbstractRule
{
    public function getName(): string
    {
        return 'sql_injection';
    }

    public function getCategory(): string
    {
        return 'injection';
    }

    public function check(string $value, string $fieldName): array
    {
        $normalized = $this->normalize($value);
        $candidates = [$value];

        if ($normalized !== $value) {
            $candidates[] = $normalized;
        }

        $patterns = [
            '/\bUNION\s+(?:ALL\s+|DISTINCT\s+)?SELECT\b/i' => 50,
            '/\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b/i' => 80,
            '/\b(?:SLEEP|BENCHMARK|PG_SLEEP)\s*\(/i' => 60,
            '/\bWAITFOR\s+DELAY\b/i' => 70,
            '/\bDBMS_PIPE\.RECEIVE_MESSAGE\b/i' => 65,
            '/\b(?:OR|AND)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/i' => 30,
            '/\b(?:OR|AND)\s+[\'"]?([a-z0-9_]+)[\'"]?\s*=\s*[\'"]?\1[\'"]?/i' => 35,
            '/;\s*(?:DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|TRUNCATE|EXEC(?:UTE)?)\b/i' => 70,
            '/\b(?:LOAD_FILE|EXTRACTVALUE|UPDATEXML|GTID_SUBSET|EXP)\s*\(/i' => 60,
            '/\bINTO\s+(?:OUT|DUMP)FILE\b/i' => 80,
            '/\bINFORMATION_SCHEMA\b/i' => 45,
            '/\b(?:CHAR|CHR|CONCAT)\s*\(/i' => 25,
            '/\b0x[0-9a-f]{4,}\b/i' => 25,
            '/\bCASE\s+WHEN\b(?:(?!\bTHEN\b)[^;]){0,80}+\bTHEN\b/i' => 25,
            '/[\'"]\s*(?:--|#|\/\*)/' => 35,
            '/\b(?:HAVING|ORDER\s+BY)\s+\d+\s*(?:--|#|\/\*|,|$)/i' => 25,
        ];

        foreach ($patterns as $pattern => $score) {
            foreach ($candidates as $candidate) {
                $result = $this->match($pattern, $candidate, $fieldName, $score, 'Potential SQL injection pattern');

                if ($result['matched']) {
                    return $result;
                }
            }
        }

        return ['matched' => false];
    }

    private function normalize(string $value): string
    {
        $normalized = preg_replace('~/\*!?\d*~', ' ', $value) ?? $value;
        $normalized = preg_replace('~\*/~', ' ', $normalized) ?? $normalized;
        $normalized = preg_replace('~--[^\r\n]*~', ' ', $normalized) ?? $normalized;
        $normalized = preg_replace('~[ \t]+~', ' ', $normalized) ?? $normalized;

        return trim($normalized);
    }
}
