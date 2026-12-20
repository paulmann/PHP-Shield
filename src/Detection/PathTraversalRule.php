<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class PathTraversalRule extends AbstractRule
{
    public function getName(): string
    {
        return 'path_traversal';
    }

    public function getCategory(): string
    {
        return 'path';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/(?:\.\.[\/\\\\]){2,}/' => 60,
            '/\.{3,}[\/\\\\]/' => 60,
            '/\.\.[\/\\\\](?:etc|proc|root|home|var|usr|boot|windows|winnt)\b/i' => 70,
            '/\/etc\/passwd\b/i' => 90,
            '/\/etc\/shadow\b/i' => 95,
            '/\/etc\/(?:group|hosts|hostname|issue|motd|sudoers)\b/i' => 85,
            '/\/\.ssh\//i' => 80,
            '/\/proc\/self\//i' => 70,
            '/\/proc\/(?:1|self)\/(?:environ|cmdline|fd|root|maps)/i' => 80,
            '/\/(?:windows|winnt)\/(?:system32|win\.ini)\b/i' => 70,
            '/\bboot\.ini\b/i' => 70,
            '/\.(?:htaccess|htpasswd|env)\b/i' => 65,
            '/\/\.git\/config\b/i' => 75,
            '/(?:%2e%2e|%2e\.|\.%2e)(?:%2f|%5c|\/|\\\\)/i' => 60,
            '/\.\.(?:%2f|%5c)/i' => 65,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential path traversal');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
