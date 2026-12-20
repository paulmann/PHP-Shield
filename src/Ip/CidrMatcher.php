<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

/**
 * IPv4 and IPv6 CIDR matching utilities.
 */
class CidrMatcher
{
    public static function ipInRange(string $ip, string $range): bool
    {
        $range = trim($range);

        if (!str_contains($range, '/')) {
            return $ip === $range;
        }

        [$subnet, $bitsStr] = explode('/', $range, 2);

        if (preg_match('/^\d+$/', $bitsStr) !== 1) {
            return false;
        }

        $bits = (int) $bitsStr;

        $ipBin = @inet_pton($ip);
        $subnetBin = @inet_pton($subnet);

        if ($ipBin === false || $subnetBin === false) {
            return false;
        }

        $ipVersion = strlen($ipBin) === 4 ? 4 : 6;
        $subnetVersion = strlen($subnetBin) === 4 ? 4 : 6;

        if ($ipVersion !== $subnetVersion) {
            return false;
        }

        $maxBits = $ipVersion === 4 ? 32 : 128;
        if ($bits < 0 || $bits > $maxBits) {
            return false;
        }

        $bytes = intdiv($bits, 8);
        $bitsLeft = $bits % 8;

        if (substr($ipBin, 0, $bytes) !== substr($subnetBin, 0, $bytes)) {
            return false;
        }

        if ($bitsLeft > 0) {
            $mask = (0xff << (8 - $bitsLeft)) & 0xff;
            return (ord($ipBin[$bytes]) & $mask) === (ord($subnetBin[$bytes]) & $mask);
        }

        return true;
    }

    /**
     * @param string[] $trustedRanges
     */
    public static function isTrusted(string $ip, array $trustedRanges): bool
    {
        foreach ($trustedRanges as $range) {
            if (self::ipInRange($ip, $range)) {
                return true;
            }
        }
        return false;
    }

    public static function isValidRange(string $range): bool
    {
        $range = trim($range);

        if ($range === '') {
            return false;
        }

        if (!str_contains($range, '/')) {
            return filter_var($range, FILTER_VALIDATE_IP) !== false;
        }

        if (substr_count($range, '/') !== 1) {
            return false;
        }

        [$subnet, $bits] = explode('/', $range, 2);

        if (filter_var($subnet, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        if (preg_match('/^\d{1,3}$/', $bits) !== 1) {
            return false;
        }

        $maxBits = filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 128 : 32;
        $bitsInt = (int) $bits;

        return $bitsInt >= 0 && $bitsInt <= $maxBits;
    }

    public static function isWildcardRange(string $range): bool
    {
        $range = trim($range);

        if (!str_contains($range, '/')) {
            return false;
        }

        [, $bits] = explode('/', $range, 2);

        return preg_match('/^\d+$/', $bits) === 1 && (int) $bits === 0;
    }
}
