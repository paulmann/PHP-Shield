<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

class PayloadRedactor
{
    private const SENSITIVE_SUBSTRINGS = [
        'password', 'passwd', 'passphrase', 'secret', 'token', 'apikey', 'api_key',
        'authorization', 'cookie', 'session', 'credit_card', 'card_number',
        'private_key', 'access_key', 'credential', 'signature', 'security_code',
        'account_number', 'totp', 'mfa', 'iban', 'bearer', 'jwt',
    ];

    private const SENSITIVE_TOKENS = [
        'pass', 'pwd', 'passcode', 'pin', 'otp', 'totp', 'auth', 'sig', 'key',
        '2fa', 'mfa', 'cvv', 'cvc', 'ssn', 'iban', 'jwt',
    ];

    private const MAX_DEPTH = 8;
    private const MAX_STRING_LENGTH = 200;
    private const MAX_ARRAY_ITEMS = 100;

    /**
     * Replace sensitive values and truncate long strings before logging.
     *
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    public static function redact(array $data, int $depth = 0): array
    {
        if ($depth >= self::MAX_DEPTH) {
            return ['_truncated' => '[DEPTH_LIMIT_REACHED]'];
        }

        $redacted = [];
        $items = 0;

        foreach ($data as $key => $value) {
            if ($items >= self::MAX_ARRAY_ITEMS) {
                $redacted['_truncated'] = '[ITEM_LIMIT_REACHED]';

                break;
            }

            $items++;
            $plainKey = is_string($key) ? $key : (string) $key;

            if (self::isSensitiveKey($plainKey)) {
                $redacted[$key] = '[REDACTED]';

                continue;
            }

            if (is_array($value)) {
                $redacted[$key] = self::redact($value, $depth + 1);

                continue;
            }

            if (is_object($value)) {
                $redacted[$key] = '[OBJECT ' . $value::class . ']';

                continue;
            }

            $redacted[$key] = is_string($value) ? self::truncate($value) : $value;
        }

        return $redacted;
    }

    public static function isSensitiveKey(string $key): bool
    {
        $lowerKey = strtolower($key);

        foreach (self::SENSITIVE_SUBSTRINGS as $sensitive) {
            if (str_contains($lowerKey, $sensitive)) {
                return true;
            }
        }

        $tokens = preg_split('/(?<=[a-z0-9])(?=[A-Z])|[^A-Za-z0-9]+/', $key, -1, PREG_SPLIT_NO_EMPTY);

        if (!is_array($tokens)) {
            return false;
        }

        foreach ($tokens as $token) {
            if (in_array(strtolower($token), self::SENSITIVE_TOKENS, true)) {
                return true;
            }
        }

        return false;
    }

    private static function truncate(string $value): string
    {
        if (str_ends_with($value, '...[truncated]')) {
            return $value;
        }

        $length = mb_check_encoding($value, 'UTF-8') ? mb_strlen($value, 'UTF-8') : strlen($value);

        if ($length <= self::MAX_STRING_LENGTH) {
            return $value;
        }

        $short = mb_check_encoding($value, 'UTF-8')
            ? mb_substr($value, 0, self::MAX_STRING_LENGTH, 'UTF-8')
            : substr($value, 0, self::MAX_STRING_LENGTH);

        return $short . '...[truncated]';
    }
}
