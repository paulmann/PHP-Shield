<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SstiRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\{\{[^}]{0,160}?(?:__class__|__mro__|__subclasses__|__globals__|__init__)\b/i' => 75,
        '/\{\{\s*(?:self|config|request|app|_self|lipsum|cycler|namespace)\b[^}]{0,80}\}\}/i' => 65,
        '/\$\{[^}]{0,120}?(?:\.getClass|forName|getenv|rt\.exec)\b/i' => 65,
        '/\{%[^%]{0,120}?(?:import|include|extends)\b/i' => 60,
        '/<%=\s|erb\.binding|freemarker\.template/i' => 45,
        '/\{\{[^}]{0,80}\}\}\s*\{%/' => 40,
        '/\{\{\s*\d+\s*\*\s*\d+\s*\}\}/' => 35,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'ssti';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'injection';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential server-side template injection');
    }
}
