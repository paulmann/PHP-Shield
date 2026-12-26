<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class FileInclusionRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\bexpect:\/\//i' => 90,
        '/\bphp:\/\/filter\b/i' => 85,
        '/\bphar:\/\//i' => 85,
        '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*(?:https?|ftp):\/\//i' => 80,
        '/\bphp:\/\/input\b/i' => 75,
        '/\b(?:php|data|zip|glob|compress\.zlib|zlib|ogg|rar|file):\/\//i' => 70,
        '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*\.\.\//i' => 70,
        '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*\.\.\\\\/i' => 70,
        '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*\/(?:etc|proc|var|tmp|home)\//i' => 65,
        '/\bfile_get_contents\s*\(\s*[\'"]?(?:https?|ftp):/i' => 60,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'file_inclusion';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'inclusion';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential file inclusion');
    }
}
