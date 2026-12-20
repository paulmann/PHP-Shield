<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class DeserializationRule extends AbstractRule
{
    public function getName(): string
    {
        return 'deserialization';
    }

    public function getCategory(): string
    {
        return 'injection';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/[OC]:\d+:["\'][A-Za-z_\\\\]/' => 80,
            '/\ba:\d+:\{[si]:/' => 55,
            '/\brO0AB[A-Za-z0-9+\/=]{8,}/' => 75,
            '/\baced0005\b/i' => 70,
            '/\b(?:java\.lang\.Runtime|java\.util\.PriorityQueue|com\.sun\.org\.apache\.(?:xalan|xpath)|org\.apache\.commons\.collections\.(?:functors|map|keyvalue))\b/i' => 75,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential unsafe deserialization payload');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
