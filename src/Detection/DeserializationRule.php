<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class DeserializationRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/[OC]:\d+:["\'][A-Za-z_\\\\]/' => 80,
        '/\brO0AB[A-Za-z0-9+\/=]{8,}/' => 75,
        '/\b(?:java\.lang\.Runtime|java\.util\.PriorityQueue|com\.sun\.org\.apache\.(?:xalan|xpath)|org\.apache\.commons\.collections\.(?:functors|map|keyvalue))\b/i' => 75,
        '/\baced0005/i' => 70,
        '/\ba:\d+:\{[si]:/' => 55,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'deserialization';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'injection';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential unsafe deserialization payload');
    }
}
