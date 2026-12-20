<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests\Support;

use Deynekin\PhpShield\Ip\DnsResolverInterface;

final class FakeDnsResolver implements DnsResolverInterface
{
    public int $reverseCalls = 0;

    public int $forwardCalls = 0;

    /**
     * @param array<string, string> $reverseMap
     * @param array<string, list<string>> $forwardMap
     */
    public function __construct(
        private readonly array $reverseMap = [],
        private readonly array $forwardMap = []
    ) {
    }

    #[\Override]
    public function reverse(string $ip): ?string
    {
        $this->reverseCalls++;

        return $this->reverseMap[$ip] ?? null;
    }

    /**
     * @return list<string>
     */
    #[\Override]
    public function forward(string $host): array
    {
        $this->forwardCalls++;

        return $this->forwardMap[$host] ?? [];
    }
}
