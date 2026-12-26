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

        clearstatcache(true, $path);
        $stat = @stat($path);
        $resolvedPath = realpath($path);
        $cacheKey = ($resolvedPath !== false ? $resolvedPath : $path)
            . ':' . (is_array($stat) ? $stat['mtime'] . ':' . $stat['size'] : '');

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

            if (str_starts_with($line, "\xEF\xBB\xBF")) {
                $line = trim(substr($line, 3));
            }

            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            $columns = str_getcsv($line, ',', '"', '');

            if (count($columns) < 2) {
                throw new ConfigurationException('GeoIP database contains a malformed line.');
            }

            $cidr = trim($columns[0] ?? '');
            $country = strtoupper(trim($columns[1] ?? ''));

            if (in_array(strtolower($cidr), ['network', 'cidr'], true)) {
                continue;
            }

            if (!str_contains($cidr, '/') || !CidrMatcher::isValidRange($cidr) || preg_match('/^[A-Z]{2}$/', $country) !== 1) {
                throw new ConfigurationException('GeoIP database contains an invalid range or country code.');
            }

            $cidr = self::normalizeMappedCidr($cidr);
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

        $this->ranges4 = self::normalizeRanges($this->ranges4);
        $this->ranges6 = self::normalizeRanges($this->ranges6);

        self::$cache[$cacheKey] = [$this->ranges4, $this->ranges6];

        if (count(self::$cache) > self::MAX_CACHE_ENTRIES) {
            self::$cache = array_slice(self::$cache, -self::MAX_CACHE_ENTRIES, null, true);
        }
    }

    #[\Override]
    public function country(string $ip): ?string
    {
        $packed = @inet_pton(trim($ip));

        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16) {
            if (substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
                $country = self::lookup($this->ranges4, substr($packed, 12));

                if ($country !== null) {
                    return $country;
                }
            }

            return self::lookup($this->ranges6, $packed);
        }

        return self::lookup($this->ranges4, $packed);
    }

    /**
     * @param list<array{start: string, end: string, country: string}> $ranges
     */
    private static function lookup(array $ranges, string $packed): ?string
    {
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
     * @param array{start: string, end: string, country: string} $a
     * @param array{start: string, end: string, country: string} $b
     */
    private static function compareRanges(array $a, array $b): int
    {
        return strcmp($a['start'], $b['start']);
    }

    /**
     * Sort the ranges and merge same-country overlaps so the binary search
     * never has to guess between conflicting entries.
     *
     * @param list<array{start: string, end: string, country: string}> $ranges
     * @return list<array{start: string, end: string, country: string}>
     */
    private static function normalizeRanges(array $ranges): array
    {
        usort($ranges, self::compareRanges(...));
        /** @var list<array{start: string, end: string, country: string}> $normalized */
        $normalized = [];
        /** @var array{start: string, end: string, country: string}|null $last */
        $last = null;

        foreach ($ranges as $range) {
            if ($last !== null && strcmp($range['start'], $last['end']) <= 0) {
                if ($range['country'] !== $last['country']) {
                    throw new ConfigurationException('GeoIP database contains overlapping ranges with different countries.');
                }

                if (strcmp($range['end'], $last['end']) > 0) {
                    $last['end'] = $range['end'];
                }

                continue;
            }

            if ($last !== null) {
                $normalized[] = $last;
            }

            $last = $range;
        }

        if ($last !== null) {
            $normalized[] = $last;
        }

        return $normalized;
    }

    private static function normalizeMappedCidr(string $cidr): string
    {
        $parts = explode('/', $cidr, 2);

        if (count($parts) !== 2) {
            return $cidr;
        }

        $bits = (int) $parts[1];
        $packed = @inet_pton(trim($parts[0]));

        if (
            $packed === false
            || strlen($packed) !== 16
            || $bits < 96
            || $bits > 128
            || substr($packed, 0, 12) !== "\0\0\0\0\0\0\0\0\0\0\xff\xff"
        ) {
            return $cidr;
        }

        $mapped = @inet_ntop(substr($packed, 12));

        return $mapped !== false ? $mapped . '/' . ($bits - 96) : $cidr;
    }

    /**
     * @return array{0: string, 1: string}|null
     */
    private static function bounds(string $cidr): ?array
    {
        $parts = explode('/', $cidr, 2);

        if (count($parts) !== 2) {
            return null;
        }

        [$subnet, $bitsText] = $parts;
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

        for ($index = $bytes - 1; $index > $fullBytes; $index--) {
            $end[$index] = "\xff";
        }

        if ($remaining > 0) {
            $hostMask = (0xff >> $remaining) & 0xff;
            $end[$fullBytes] = chr(ord($start[$fullBytes]) | $hostMask);
        } elseif ($fullBytes < $bytes) {
            $end[$fullBytes] = "\xff";
        }

        return [$start, $end];
    }
}
