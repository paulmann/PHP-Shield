<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class HeaderInjectionRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/%(?:0d|0a)(?:%0d|%0a)(?:set-cookie|location|content-type)/i' => 70,
        '/(?:\r|\n)+\s*(?:set-cookie|location|content-type|content-disposition|refresh)\s*:/i' => 65,
        '/\b(?:set-cookie|location)\s*:[^\r\n]{0,200}(?:\r|\n)/i' => 60,
        '/(?:\r|\n)\s*[A-Za-z0-9-]{2,40}\s*:/i' => 60,
        '/%0[da](?:%0[da]|\\\\r|\\\\n|\\r|\\n)/i' => 55,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'header_injection';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'headers';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential HTTP header (CRLF) injection');
    }
}
