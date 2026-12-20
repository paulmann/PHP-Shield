<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

/**
 * Password hashing helper preferring Argon2id when the runtime supports it.
 */
final class PasswordHasher
{
    public static function algorithm(): string
    {
        return defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
    }

    /**
     * @return array<string, int>|null
     */
    public static function options(): ?array
    {
        if (defined('PASSWORD_ARGON2ID') && self::algorithm() === PASSWORD_ARGON2ID) {
            return ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 2];
        }

        return null;
    }

    public static function hash(string $password): string
    {
        $options = self::options();

        return $options !== null
            ? password_hash($password, self::algorithm(), $options)
            : password_hash($password, self::algorithm());
    }

    public static function verify(string $password, string $hash): bool
    {
        return $hash !== '' && password_verify($password, $hash);
    }

    public static function needsRehash(string $hash): bool
    {
        $options = self::options();

        return $options !== null
            ? password_needs_rehash($hash, self::algorithm(), $options)
            : password_needs_rehash($hash, self::algorithm());
    }
}
