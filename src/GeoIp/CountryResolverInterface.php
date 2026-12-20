<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\GeoIp;

interface CountryResolverInterface
{
    /**
     * Return the ISO 3166-1 alpha-2 country code or null when unknown.
     */
    public function country(string $ip): ?string;
}
