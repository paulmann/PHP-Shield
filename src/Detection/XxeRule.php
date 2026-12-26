<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class XxeRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/<!\s*ENTITY\b/i' => 75,
        '/\bSYSTEM\s*["\'](?:file|http|https|ftp|gopher|php|netdoc):\/\//i' => 75,
        '/<!\s*DOCTYPE[^>\[]{0,160}\[/i' => 65,
        '/<\s*(?:xi:include|xinclude)\b/i' => 60,
        '/\bPUBLIC\s*["\'][^"\']+["\']\s*["\'](?:http|https|file|ftp):/i' => 55,
        '/\bSYSTEM\s*["\'][^"\']+["\']/i' => 55,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'xxe';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'injection';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential XML external entity (XXE) payload');
    }
}
