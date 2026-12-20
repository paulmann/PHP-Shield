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

        $classes = 0;
        $classes += preg_match('/[a-z]/', $password) === 1 ? 1 : 0;
        $classes += preg_match('/[A-Z]/', $password) === 1 ? 1 : 0;
        $classes += preg_match('/\d/', $password) === 1 ? 1 : 0;
        $classes += preg_match('/[^A-Za-z0-9]/', $password) === 1 ? 1 : 0;

        if ($classes < 3) {
            $problems[] = 'Password must contain at least three of: lowercase, uppercase, digits, symbols.';
        }

        if (in_array(strtolower($password), self::COMMON_PASSWORDS, true)) {
            $problems[] = 'Password is too common.';
        }

        if (is_string($username) && strlen($username) >= 3 && stripos($password, $username) !== false) {
            $problems[] = 'Password must not contain the username.';
        }

        if (preg_match('/(.)\1{3,}/', $password) === 1) {
            $problems[] = 'Password contains a long run of repeated characters.';
        }

        return $problems;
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
        $classes = 0;
        $classes += preg_match('/[a-z]/', $password) === 1 ? 1 : 0;
        $classes += preg_match('/[A-Z]/', $password) === 1 ? 1 : 0;
        $classes += preg_match('/\d/', $password) === 1 ? 1 : 0;
        $classes += preg_match('/[^A-Za-z0-9]/', $password) === 1 ? 1 : 0;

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
