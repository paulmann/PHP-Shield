<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SqlInjectionRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b/i' => 80,
        '/\bINTO\s+(?:OUT|DUMP)FILE\b/i' => 80,
        '/\bWAITFOR\s+DELAY\b/i' => 70,
        '/;\s*(?:DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|TRUNCATE|EXEC(?:UTE)?)\b/i' => 70,
        '/\bDBMS_PIPE\.RECEIVE_MESSAGE\b/i' => 65,
        '/\b(?:SLEEP|BENCHMARK|PG_SLEEP)\s*\(/i' => 60,
        '/\b(?:LOAD_FILE|EXTRACTVALUE|UPDATEXML|GTID_SUBSET|EXP)\s*\(/i' => 60,
        '/\bUNION\s+(?:ALL\s+|DISTINCT\s+)?SELECT\b/i' => 50,
        '/\bINFORMATION_SCHEMA\b/i' => 45,
        '/\b(?:OR|AND)\s+[\'"]?([a-z_][a-z0-9_]*)[\'"]?\s*=\s*[\'"]?\1[\'"]?/i' => 35,
        '/[\'"]\s*(?:--|#|\/\*)/' => 35,
        '/\b(?:OR|AND)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/i' => 30,
        '/\b(?:CHAR|CHR|CONCAT)\s*\(/i' => 25,
        '/\b0x[0-9a-f]{4,}\b/i' => 25,
        '/\bCASE\s+WHEN\b(?:(?!\bTHEN\b)[^;]){0,80}+\bTHEN\b/i' => 25,
        '/\b(?:HAVING|ORDER\s+BY)\s+\d+\s*(?:--|#|\/\*|,|$)/i' => 25,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'sql_injection';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'injection';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        $normalized = $this->normalize($value);
        $candidates = [$value];

        if ($normalized !== $value) {
            $candidates[] = $normalized;
        }

        $patterns = self::PATTERNS;
        arsort($patterns);

        foreach ($patterns as $pattern => $score) {
            foreach ($candidates as $candidate) {
                $result = $this->match(
                    $pattern,
                    $candidate,
                    $fieldName,
                    $score,
                    'Potential SQL injection pattern',
                    $value
                );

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
        $normalized = preg_replace('~#[^\r\n]*~', ' ', $normalized) ?? $normalized;
        $normalized = preg_replace('~[ \t]+~', ' ', $normalized) ?? $normalized;

        return trim($normalized);
    }
}
