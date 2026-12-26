<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\GeoIp\CsvCountryResolver;
use PHPUnit\Framework\TestCase;

class GeoIpCountryResolverTest extends TestCase
{
    public function testResolvesIpv4AndIpv6CidrRows(): void
    {
        $path = sys_get_temp_dir() . '/php-shield-geoip-' . bin2hex(random_bytes(4)) . '.csv';
        file_put_contents($path, "network,country\n203.0.113.0/24,RU\n198.51.100.0/24,US\n2001:db8::/32,DE\n");

        try {
            $resolver = new CsvCountryResolver($path);

            $this->assertSame('RU', $resolver->country('203.0.113.42'));
            $this->assertSame('US', $resolver->country('198.51.100.7'));
            $this->assertSame('US', $resolver->country('::ffff:198.51.100.7'));
            $this->assertSame('DE', $resolver->country('2001:db8::1'));
            $this->assertNull($resolver->country('192.0.2.1'));
            $this->assertNull($resolver->country('not-an-ip'));
        } finally {
            @unlink($path);
        }
    }

    public function testAcceptsBomAndMappedIpv6Ranges(): void
    {
        $path = sys_get_temp_dir() . '/php-shield-geoip-bom-' . bin2hex(random_bytes(4)) . '.csv';
        file_put_contents($path, "\xEF\xBB\xBFCIDR,Country\n::ffff:203.0.113.0/120,RU\n");

        try {
            $resolver = new CsvCountryResolver($path);

            $this->assertSame('RU', $resolver->country('203.0.113.42'));
            $this->assertSame('RU', $resolver->country('::ffff:203.0.113.42'));
        } finally {
            @unlink($path);
        }
    }

    public function testRejectsOverlappingRangesWithConflictingCountries(): void
    {
        $path = sys_get_temp_dir() . '/php-shield-geoip-overlap-' . bin2hex(random_bytes(4)) . '.csv';
        file_put_contents($path, "network,country\n10.0.0.0/8,RU\n10.1.0.0/16,US\n");

        try {
            $this->expectException(ConfigurationException::class);
            new CsvCountryResolver($path);
        } finally {
            @unlink($path);
        }
    }

    public function testRejectsInvalidDatabaseRows(): void
    {
        $path = sys_get_temp_dir() . '/php-shield-geoip-bad-' . bin2hex(random_bytes(4)) . '.csv';
        file_put_contents($path, "203.0.113.0/24,RUS\n");

        try {
            $this->expectException(ConfigurationException::class);
            new CsvCountryResolver($path);
        } finally {
            @unlink($path);
        }
    }

    public function testMissingDatabaseFailsLoudly(): void
    {
        $this->expectException(ConfigurationException::class);
        new CsvCountryResolver(sys_get_temp_dir() . '/missing-php-shield-geoip.csv');
    }
}
