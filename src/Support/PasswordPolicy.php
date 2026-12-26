<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

/**
 * Password strength policy and lightweight entropy score (0..4), adapted from
 * the iya.ru PasswordHasher checks.
 */
final class PasswordPolicy
{
    private const array COMMON_PASSWORDS = [
        'password', 'password123', '123456', '12345678', '123456789', 'qwerty',
        'qwerty123', '111111', 'abc123', 'letmein', 'welcome', 'admin', 'admin123',
        'iloveyou', 'monkey', 'dragon', 'football', 'master', 'sunshine', 'princess',
        'login', 'passw0rd', 'starwars', 'trustno1', 'whatever', 'qazwsx', '654321',
        '000000', '1q2w3e4r', 'zaq12wsx', 'qwertyuiop', 'asdfghjkl', 'changeme',
    ];

    public function __construct(
        private readonly int $minLength = 12,
        private readonly int $maxLength = 4096
    ) {
    }

    /**
     * @return list<string> human-readable problems; empty when acceptable
     */
    public function validate(string $password, ?string $username = null): array
    {
        $problems = [];
        $length = mb_strlen($password, 'UTF-8');

        if ($length < $this->minLength) {
            $problems[] = "Password must be at least {$this->minLength} characters long.";
        }

        if ($length > $this->maxLength) {
            $problems[] = "Password must not be longer than {$this->maxLength} characters.";
        }

        if (self::characterClasses($password) < 3) {
            $problems[] = 'Password must contain at least three of: lowercase, uppercase, digits, symbols.';
        }

        if (in_array(strtolower($password), self::COMMON_PASSWORDS, true)) {
            $problems[] = 'Password is too common.';
        }

        if (is_string($username) && self::containsUsername($password, $username)) {
            $problems[] = 'Password must not contain the username.';
        }

        $repeatPattern = mb_check_encoding($password, 'UTF-8') ? '/(.)\1{3,}/us' : '/(.)\1{3,}/s';

        if (preg_match($repeatPattern, $password) === 1) {
            $problems[] = 'Password contains a long run of repeated characters.';
        }

        return $problems;
    }

    private static function characterClasses(string $password): int
    {
        if (!mb_check_encoding($password, 'UTF-8')) {
            $classes = 0;
            $classes += preg_match('/[a-z]/', $password) === 1 ? 1 : 0;
            $classes += preg_match('/[A-Z]/', $password) === 1 ? 1 : 0;
            $classes += preg_match('/\d/', $password) === 1 ? 1 : 0;
            $classes += preg_match('/[^A-Za-z0-9]/', $password) === 1 ? 1 : 0;

            return $classes;
        }

        $classes = 0;
        $classes += preg_match('/\p{Ll}/u', $password) === 1 ? 1 : 0;
        $classes += preg_match('/\p{Lu}/u', $password) === 1 ? 1 : 0;
        $classes += preg_match('/\p{Nd}/u', $password) === 1 ? 1 : 0;
        $classes += preg_match('/[^\p{L}\p{N}]/u', $password) === 1 ? 1 : 0;

        return $classes;
    }

    private static function containsUsername(string $password, string $username): bool
    {
        $usernameLength = mb_check_encoding($username, 'UTF-8')
            ? mb_strlen($username, 'UTF-8')
            : strlen($username);

        if ($usernameLength < 3) {
            return false;
        }

        if (mb_check_encoding($password, 'UTF-8') && mb_check_encoding($username, 'UTF-8')) {
            return mb_stripos($password, $username, 0, 'UTF-8') !== false;
        }

        return stripos($password, $username) !== false;
    }

    public function isAcceptable(string $password, ?string $username = null): bool
    {
        return $this->validate($password, $username) === [];
    }

    /**
     * 0 (very weak) .. 4 (strong), for a UI strength meter.
     */
    public function score(string $password): int
    {
        $length = mb_strlen($password, 'UTF-8');
        $classes = self::characterClasses($password);

        $score = 0;
        $score += $length >= 8 ? 1 : 0;
        $score += $length >= 12 ? 1 : 0;
        $score += $length >= 20 ? 1 : 0;
        $score += $classes >= 3 ? 1 : 0;
        $score -= $this->validate($password) === [] ? 0 : 1;

        return max(0, min(4, $score));
    }

    /**
     * @return list<string>
     */
    public static function commonPasswords(): array
    {
        return self::COMMON_PASSWORDS;
    }
}
