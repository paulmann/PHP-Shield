<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\GeoIp;

interface CountryResolverInterface
{
    /**
     * Return the ISO 3166-1 alpha-2 country code or null when unknown.
     * Implementations should catch their own I/O errors and log them; the
     * shield treats any exception as "unknown" and fails open (allows the
     * request) rather than denying traffic.
     */
    public function country(string $ip): ?string;
}
