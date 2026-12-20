<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class FileInclusionRule extends AbstractRule
{
    public function getName(): string
    {
        return 'file_inclusion';
    }

    public function getCategory(): string
    {
        return 'inclusion';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/\bphp:\/\/filter\b/i' => 85,
            '/\bphp:\/\/input\b/i' => 75,
            '/\bexpect:\/\//i' => 90,
            '/\bphar:\/\//i' => 85,
            '/\b(?:php|data|zip|glob|compress\.zlib|ogg|rar|file):\/\//i' => 70,
            '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*(?:https?|ftp):\/\//i' => 80,
            '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*\.\.\//i' => 70,
            '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"]?\s*\/(?:etc|proc|var|tmp|home)\//i' => 65,
            '/\bfile_get_contents\s*\(\s*[\'"]?(?:https?|ftp):/i' => 60,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential file inclusion');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
