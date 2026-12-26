<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

/**
 * Minimal HTTP GET abstraction so the providers can be tested without network.
 */
interface HttpTransportInterface
{
    /**
     * Implementations must use HTTPS, must not follow redirects, must verify
     * TLS certificates and must validate the destination before connecting.
     * Response header names are expected in lower case.
     *
     * @param array<string, string> $headers
     * @return array{status: int, body: string, headers: array<string, string>}
     * @throws \Deynekin\PhpShield\Exception\ThreatIntelException on transport failure
     * @throws \Deynekin\PhpShield\Exception\SsrfException when the destination is unsafe
     */
    public function get(string $url, array $headers, float $timeout): array;
}
