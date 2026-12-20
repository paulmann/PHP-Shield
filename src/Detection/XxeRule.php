<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class XxeRule extends AbstractRule
{
    public function getName(): string
    {
        return 'xxe';
    }

    public function getCategory(): string
    {
        return 'injection';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/<!\s*ENTITY\b/i' => 75,
            '/<!\s*DOCTYPE[^>\[]{0,160}\[/i' => 65,
            '/\bSYSTEM\s*["\'](?:file|http|https|ftp|gopher|php|netdoc):\/\//i' => 75,
            '/\bPUBLIC\s*["\'][^"\']+["\']\s*["\'](?:http|https|file|ftp):/i' => 55,
            '/<\s*(?:xi:include|xinclude)\b/i' => 60,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential XML external entity (XXE) payload');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
