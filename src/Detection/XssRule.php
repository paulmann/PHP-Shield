<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class XssRule extends AbstractRule
{
    public function getName(): string
    {
        return 'xss';
    }

    public function getCategory(): string
    {
        return 'xss';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/<script\b/i' => 90,
            '/(?:href|src|action|formaction|xlink:href|data|srcdoc)\s*=\s*[\'"]?\s*(?:javascript|vbscript)\s*:/i' => 80,
            '/\b(?:javascript|vbscript)\s*:\s*(?:[a-z_$][\w$]*\s*\(|void\b|this\b|document\b|window\b|eval\b|location\b|fetch\b)/i' => 70,
            '/\bdata\s*:\s*text\/html/i' => 75,
            '/<[^>]*\bon[a-z]{3,}\s*=/i' => 60,
            '/\bon(?:error|load|click|mouseover|mouseout|focus|blur|submit|change|input|keydown|keyup|keypress|dblclick|contextmenu|pointer\w+|animation\w+|transition\w+)\s*=\s*[\'"`]?\s*(?:alert|confirm|prompt|eval|document|window|location|fetch|this)\b/i' => 60,
            '/<iframe\b/i' => 50,
            '/<object\b/i' => 50,
            '/<embed\b/i' => 50,
            '/<meta\b[^>]*http-equiv\s*=\s*[\'"]?refresh/i' => 50,
            '/\bdocument\.(?:cookie|write|location|domain)/i' => 40,
            '/\beval\s*\(/i' => 65,
            '/\bnew\s+Function\s*\(/i' => 55,
            '/\bexpression\s*\(/i' => 60,
            '/\bsrcdoc\s*=/i' => 55,
            '/\b(?:setTimeout|setInterval)\s*\(\s*[\'"]/i' => 45,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential XSS pattern');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
