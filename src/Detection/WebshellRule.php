<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class WebshellRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\beval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)/i' => 90,
        '/\b(?:c99|r57|wso\d?|b374k|phpspy|ani-shell|weevely|js-shell|china\s?chopper)\b/i' => 85,
        '/\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|file_get_contents|assert)\s*\(/i' => 85,
        '/\b(?:assert|create_function)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i' => 85,
        '/\b(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i' => 85,
        '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,80}\]\s*\(/i' => 85,
        '/\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)/i' => 80,
        '/\bpreg_replace\s*\(\s*[\'"]\/[^\'"]*\/[a-z]*e[a-z]*[\'"]/i' => 75,
        '/\b(?:move_uploaded_file|file_put_contents)\s*\([^)]*\$_(?:GET|POST|REQUEST|FILES)/i' => 75,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'webshell';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'webshell';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential webshell or backdoor payload');
    }
}
