<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

use Deynekin\PhpShield\Exception\ConfigurationException;

/**
 * RFC 6238 TOTP (SHA-1, 30-second period, 6 digits) for optional admin 2FA.
 */
final class Totp
{
    public const PERIOD = 30;

    public const DIGITS = 6;

    public static function verify(string $secret, string $code, int $window = 1, ?int $now = null): bool
    {
        return self::verifyWithCounter($secret, $code, $window, $now) !== null;
    }

    /**
     * Verify a code and return the matched TOTP time-step, or null.
     *
     * The highest matching step in the tolerance window is returned; callers
     * persist it and reject codes with a counter <= the stored value.
     */
    public static function verifyWithCounter(string $secret, string $code, int $window = 1, ?int $now = null): ?int
    {
        $key = self::base32Decode($secret);

        if ($key === null || $key === '') {
            return null;
        }

        $normalized = preg_replace('/\s+/', '', $code) ?? '';

        if (preg_match('/^\d{' . self::DIGITS . '}$/', $normalized) !== 1) {
            return null;
        }

        $timestamp = $now ?? time();
        $counter = intdiv($timestamp, self::PERIOD);
        $window = max(0, $window);

        for ($offset = $window; $offset >= -$window; $offset--) {
            $candidate = $counter + $offset;

            if ($candidate < 0) {
                continue;
            }

            $expected = self::hotp($key, $candidate);

            if (hash_equals($expected, $normalized)) {
                return $candidate;
            }
        }

        return null;
    }

    public static function code(string $secret, ?int $now = null): ?string
    {
        $key = self::base32Decode($secret);

        if ($key === null || $key === '') {
            return null;
        }

        return self::hotp($key, intdiv($now ?? time(), self::PERIOD));
    }

    /**
     * A configured TOTP secret must be valid base32 and decode to at least
     * 16 bytes (128 bits), the minimum recommended by RFC 4226 §4.6.
     */
    public static function isValidSecret(string $secret): bool
    {
        $key = self::base32Decode($secret);

        return $key !== null && strlen($key) >= 16;
    }

    public static function assertValidSecret(string $secret): void
    {
        if (!self::isValidSecret($secret)) {
            throw new ConfigurationException(
                "Configuration key 'admin.totp_secret' must be valid base32 that decodes to at least 16 bytes."
            );
        }
    }

    private static function hotp(string $key, int $counter): string
    {
        $binary = pack('N2', ($counter >> 32) & 0xffffffff, $counter & 0xffffffff);
        $hash = hash_hmac('sha1', $binary, $key, true);
        $offset = ord($hash[19]) & 0x0f;

        $value = ((ord($hash[$offset]) & 0x7f) << 24)
            | ((ord($hash[$offset + 1]) & 0xff) << 16)
            | ((ord($hash[$offset + 2]) & 0xff) << 8)
            | (ord($hash[$offset + 3]) & 0xff);

        $modulo = 10 ** self::DIGITS;

        return str_pad((string) ($value % $modulo), self::DIGITS, '0', STR_PAD_LEFT);
    }

    private static function base32Decode(string $secret): ?string
    {
        $normalized = strtoupper(preg_replace('/\s+/', '', $secret) ?? '');

        if ($normalized === '' || preg_match('/^[A-Z2-7]+=*$/', $normalized) !== 1) {
            return null;
        }

        $clean = rtrim($normalized, '=');

        if ($clean === '') {
            return null;
        }

        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $buffer = 0;
        $bits = 0;
        $output = '';

        $length = strlen($clean);

        for ($i = 0; $i < $length; $i++) {
            $position = strpos($alphabet, $clean[$i]);

            if ($position === false) {
                return null;
            }

            $buffer = ($buffer << 5) | $position;
            $bits += 5;

            if ($bits >= 8) {
                $bits -= 8;
                $output .= chr(($buffer >> $bits) & 0xff);
            }
        }

        return $output;
    }
}
