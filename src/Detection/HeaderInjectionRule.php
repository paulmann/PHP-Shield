<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class HeaderInjectionRule extends AbstractRule
{
    public function getName(): string
    {
        return 'header_injection';
    }

    public function getCategory(): string
    {
        return 'headers';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/%(?:0d|0a)(?:%0d|%0a)(?:set-cookie|location|content-type)/i' => 70,
            '/(?:\r|\n)+\s*(?:set-cookie|location|content-type|content-disposition|refresh)\s*:/i' => 65,
            '/\b(?:set-cookie|location)\s*:[^\r\n]{0,200}(?:\r|\n)/i' => 60,
            '/%0[da](?:%0[da]|\\\\r|\\\\n|\\r|\\n)/i' => 55,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential HTTP header (CRLF) injection');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
