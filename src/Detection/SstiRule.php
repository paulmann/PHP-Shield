<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SstiRule extends AbstractRule
{
    public function getName(): string
    {
        return 'ssti';
    }

    public function getCategory(): string
    {
        return 'injection';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/\{\{\s*(?:self|config|request|app|_self|lipsum|cycler|namespace)\b/i' => 65,
            '/\{\{[^}]{0,160}?(?:__class__|__mro__|__subclasses__|__globals__|__init__)\b/i' => 75,
            '/\{%[^%]{0,120}?(?:import|include|extends)\b/i' => 60,
            '/\$\{[^}]{0,120}?(?:\.getClass|forName|getenv|rt\.exec)\b/i' => 65,
            '/\{\{[^}]{0,80}\}\}\s*\{\{%/' => 40,
            '/<%=\s|erb\.binding|freemarker\.template/i' => 45,
            '/\{\{\s*\d+\s*\*\s*\d+\s*\}\}/' => 35,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential server-side template injection');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
