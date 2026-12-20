<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

/**
 * Forward-confirmed reverse DNS lookup seam for crawler verification.
 */
interface DnsResolverInterface
{
    public function reverse(string $ip): ?string;

    /**
     * @return list<string>
     */
    public function forward(string $host): array;
}
