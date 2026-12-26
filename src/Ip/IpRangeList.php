<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

use Deynekin\PhpShield\Exception\ConfigurationException;

/**
 * List of blocked/allowed IP ranges in the shapes Wordfence-style rules use:
 * exact address, CIDR, IPv4 wildcard/group range (`192.0.2.*`, `192.0.2.[1-100]`)
 * and a linear range (`192.0.2.1-192.0.2.100`, IPv6: `2001:db8::1-2001:db8::ff`).
 */
final class IpRangeList
{
    /**
     * @var list<string>
     */
    private readonly array $ranges;

    /**
     * @param list<string> $ranges
     */
    public function __construct(array $ranges)
    {
        $clean = [];

        foreach ($ranges as $range) {
            $range = trim($range);

            if ($range === '') {
                continue;
            }

            if (!self::isValid($range)) {
                throw new ConfigurationException("Configuration key 'blocked_ranges' contains an invalid IP range: '{$range}'.");
            }

            $clean[] = $range;
        }

        $this->ranges = $clean;
    }

    public function isEmpty(): bool
    {
        return $this->ranges === [];
    }

    /**
     * @return list<string>
     */
    public function ranges(): array
    {
        return $this->ranges;
    }

    public function contains(string $ip): bool
    {
        $original = trim($ip);
        $canonical = self::canonicalIp($original);

        if ($canonical === null) {
            return false;
        }

        foreach ($this->ranges as $range) {
            if (self::matches($canonical, $range)) {
                return true;
            }

            if ($original !== $canonical && self::matches($original, $range)) {
                return true;
            }
        }

        return false;
    }

    public static function isValid(string $range): bool
    {
        $range = trim($range);

        if ($range === '') {
            return false;
        }

        if (str_contains($range, '-') && !str_contains($range, '[')) {
            $bounds = explode('-', $range, 2);

            if (count($bounds) !== 2) {
                return false;
            }

            $start = self::canonicalIp(trim($bounds[0]));
            $end = self::canonicalIp(trim($bounds[1]));

            if ($start === null || $end === null) {
                return false;
            }

            $startBin = @inet_pton($start);
            $endBin = @inet_pton($end);

            return $startBin !== false
                && $endBin !== false
                && strlen($startBin) === strlen($endBin)
                && strcmp($startBin, $endBin) <= 0;
        }

        if (str_contains($range, '*') || str_contains($range, '[')) {
            return self::isValidIpv4Pattern($range);
        }

        return CidrMatcher::isValidRange($range);
    }

    private static function matches(string $ip, string $range): bool
    {
        if (str_contains($range, '-') && !str_contains($range, '[')) {
            $bounds = explode('-', $range, 2);

            if (count($bounds) !== 2) {
                return false;
            }

            $start = self::canonicalIp(trim($bounds[0]));
            $end = self::canonicalIp(trim($bounds[1]));

            if ($start === null || $end === null) {
                return false;
            }

            $ipBin = @inet_pton($ip);
            $startBin = @inet_pton($start);
            $endBin = @inet_pton($end);

            if ($ipBin === false || $startBin === false || $endBin === false) {
                return false;
            }

            if (strlen($ipBin) !== strlen($startBin) || strlen($ipBin) !== strlen($endBin)) {
                return false;
            }

            return strcmp($startBin, $ipBin) <= 0 && strcmp($ipBin, $endBin) <= 0;
        }

        if (str_contains($range, '*') || str_contains($range, '[')) {
            return self::matchesIpv4Pattern($ip, $range);
        }

        $canonicalRange = self::canonicalIp($range);

        if ($canonicalRange !== null) {
            return $ip === $canonicalRange;
        }

        return CidrMatcher::ipInRange($ip, self::canonicalizeCidr($range));
    }

    private static function isValidIpv4Pattern(string $pattern): bool
    {
        $groups = explode('.', $pattern);

        if (count($groups) !== 4) {
            return false;
        }

        foreach ($groups as $group) {
            if (!self::isValidIpv4Group($group)) {
                return false;
            }
        }

        return true;
    }

    private static function isValidIpv4Group(string $group): bool
    {
        if ($group === '*') {
            return true;
        }

        if (preg_match('/^\d{1,3}$/', $group) === 1) {
            return (int) $group <= 255;
        }

        if (preg_match('/^\[(\d{1,3})-(\d{1,3})\]$/', $group, $matches) === 1) {
            $start = (int) $matches[1];
            $end = (int) $matches[2];

            return $start <= $end && $end <= 255;
        }

        return false;
    }

    private static function matchesIpv4Pattern(string $ip, string $pattern): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return false;
        }

        $ipGroups = explode('.', $ip);
        $patternGroups = explode('.', $pattern);

        if (count($ipGroups) !== 4 || count($patternGroups) !== 4) {
            return false;
        }

        foreach ($patternGroups as $index => $group) {
            if ($group === '*') {
                continue;
            }

            $octet = (int) $ipGroups[$index];

            if (preg_match('/^\[(\d{1,3})-(\d{1,3})\]$/', $group, $matches) === 1) {
                if ($octet < (int) $matches[1] || $octet > (int) $matches[2]) {
                    return false;
                }

                continue;
            }

            if ($octet !== (int) $group) {
                return false;
            }
        }

        return true;
    }

    private static function canonicalizeCidr(string $range): string
    {
        if (!str_contains($range, '/')) {
            return $range;
        }

        $parts = explode('/', $range, 2);

        if (count($parts) !== 2) {
            return $range;
        }

        $packed = @inet_pton(trim($parts[0]));

        if ($packed === false) {
            return $range;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $bits = (int) $parts[1];

            if ($bits >= 96) {
                $mapped = @inet_ntop(substr($packed, 12));

                return ($mapped !== false ? $mapped : trim($parts[0])) . '/' . ($bits - 96);
            }
        }

        return $range;
    }

    private static function canonicalIp(string $ip): ?string
    {
        $ip = trim($ip);

        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = @inet_pton($ip);

        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $mapped = @inet_ntop(substr($packed, 12));

            return $mapped !== false ? $mapped : null;
        }

        $canonical = @inet_ntop($packed);

        return $canonical !== false ? $canonical : null;
    }
}
