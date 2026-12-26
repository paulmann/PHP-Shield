<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class PathTraversalRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\/etc\/shadow\b/i' => 95,
        '/\/etc\/passwd\b/i' => 90,
        '/\\\\etc\\\\passwd\b/i' => 90,
        '/\/etc\/(?:group|hosts|hostname|issue|motd|sudoers)\b/i' => 85,
        '/\/\.ssh\//i' => 80,
        '/\/proc\/(?:1|self)\/(?:environ|cmdline|fd|root|maps)/i' => 80,
        '/\/\.git\/config\b/i' => 75,
        '/\.\.[\/\\\\](?:etc|proc|root|home|var|usr|boot|windows|winnt)\b/i' => 70,
        '/\/(?:windows|winnt)\/(?:system32|win\.ini)\b/i' => 70,
        '/[A-Za-z]:[\\\\\/](?:Windows|WINNT|System32|Users|Program Files)\b/i' => 70,
        '/\bboot\.ini\b/i' => 70,
        '/\/proc\/self\//i' => 70,
        '/\.(?:htaccess|htpasswd|env)\b/i' => 65,
        '/\.\.(?:%2f|%5c)/i' => 65,
        '/(?:\.\.[\/\\\\]){2,}/' => 60,
        '/\.{3,}[\/\\\\]/' => 60,
        '/(?:%2e%2e|%2e\.|\.%2e)(?:%2f|%5c|\/|\\\\)/i' => 60,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'path_traversal';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'path';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential path traversal');
    }
}
