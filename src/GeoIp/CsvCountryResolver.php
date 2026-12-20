<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\GeoIp;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Ip\CidrMatcher;

/**
 * Country resolver backed by a simple CSV of CIDR,country_code rows (for
 * example exported from MaxMind GeoLite2 Country data).
 */
final class CsvCountryResolver implements CountryResolverInterface
{
    private const MAX_CACHE_ENTRIES = 8;

    /**
     * @var list<array{start: string, end: string, country: string}>
     */
    private array $ranges4 = [];

    /**
     * @var list<array{start: string, end: string, country: string}>
     */
    private array $ranges6 = [];

    /**
     * @var array<string, array{0: list<array{start: string, end: string, country: string}>, 1: list<array{start: string, end: string, country: string}>}>
     */
    private static array $cache = [];

    public function __construct(string $path)
    {
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            throw new ConfigurationException('GeoIP database file is not readable: ' . $path);
        }

        $stat = @stat($path);
        $cacheKey = (realpath($path) ?: $path) . ':' . (is_array($stat) ? $stat['mtime'] . ':' . $stat['size'] : '');

        if (isset(self::$cache[$cacheKey])) {
            [$this->ranges4, $this->ranges6] = self::$cache[$cacheKey];

            return;
        }

        $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        if ($lines === false) {
            throw new ConfigurationException('GeoIP database file could not be read: ' . $path);
        }

        foreach ($lines as $line) {
            $line = trim($line);

            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            $columns = str_getcsv($line, ',', '"', '');

            if (count($columns) < 2) {
                throw new ConfigurationException('GeoIP database contains a malformed line.');
            }

            $cidr = trim((string) $columns[0]);
            $country = strtoupper(trim((string) $columns[1]));

            if ($cidr === 'network' || $cidr === 'cidr') {
                continue;
            }

            if (!str_contains($cidr, '/') || !CidrMatcher::isValidRange($cidr) || preg_match('/^[A-Z]{2}$/', $country) !== 1) {
                throw new ConfigurationException('GeoIP database contains an invalid range or country code.');
            }

            $bounds = self::bounds($cidr);

            if ($bounds === null) {
                throw new ConfigurationException('GeoIP database contains an invalid CIDR range.');
            }

            if (strlen($bounds[0]) === 4) {
                $this->ranges4[] = ['start' => $bounds[0], 'end' => $bounds[1], 'country' => $country];
            } else {
                $this->ranges6[] = ['start' => $bounds[0], 'end' => $bounds[1], 'country' => $country];
            }
        }

        usort($this->ranges4, static fn (array $a, array $b): int => strcmp($a['start'], $b['start']));
        usort($this->ranges6, static fn (array $a, array $b): int => strcmp($a['start'], $b['start']));

        self::$cache[$cacheKey] = [$this->ranges4, $this->ranges6];

        if (count(self::$cache) > self::MAX_CACHE_ENTRIES) {
            self::$cache = array_slice(self::$cache, -self::MAX_CACHE_ENTRIES, null, true);
        }
    }

    public function country(string $ip): ?string
    {
        $packed = @inet_pton(trim($ip));

        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $packed = substr($packed, 12);
        }

        $ranges = strlen($packed) === 4 ? $this->ranges4 : $this->ranges6;
        $low = 0;
        $high = count($ranges) - 1;
        $candidate = null;

        while ($low <= $high) {
            $middle = intdiv($low + $high, 2);

            if (strcmp($ranges[$middle]['start'], $packed) <= 0) {
                $candidate = $ranges[$middle];
                $low = $middle + 1;
            } else {
                $high = $middle - 1;
            }
        }

        if ($candidate === null || strcmp($packed, $candidate['end']) > 0) {
            return null;
        }

        return $candidate['country'];
    }

    /**
     * @return array{0: string, 1: string}|null
     */
    private static function bounds(string $cidr): ?array
    {
        [$subnet, $bitsText] = explode('/', $cidr, 2);
        $packed = @inet_pton(trim($subnet));

        if ($packed === false || preg_match('/^\d{1,3}$/', $bitsText) !== 1) {
            return null;
        }

        $maxBits = strlen($packed) * 8;
        $bits = (int) $bitsText;

        if ($bits < 0 || $bits > $maxBits) {
            return null;
        }

        $bytes = strlen($packed);
        $fullBytes = intdiv($bits, 8);
        $remaining = $bits % 8;
        $start = str_repeat("\0", $bytes);

        for ($index = 0; $index < $bytes; $index++) {
            if ($index < $fullBytes) {
                $start[$index] = $packed[$index];
            } elseif ($index === $fullBytes && $remaining > 0) {
                $mask = (0xff << (8 - $remaining)) & 0xff;
                $start[$index] = chr(ord($packed[$index]) & $mask);
            }
        }

        $end = $start;

        for ($index = $bytes - 1; $index >= $fullBytes; $index--) {
            $end[$index] = "\xff";

            if ($index === $fullBytes && $remaining === 0) {
                break;
            }
        }

        return [$start, $end];
    }
}
