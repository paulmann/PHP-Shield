<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

class PayloadRedactor
{
    private const array SENSITIVE_SUBSTRINGS = [
        'password', 'passwd', 'passphrase', 'secret', 'token', 'apikey', 'api_key',
        'authorization', 'cookie', 'session', 'credit_card', 'creditcard', 'card_number', 'cardnumber',
        'private_key', 'access_key', 'credential', 'signature', 'security_code',
        'account_number', 'totp', 'mfa', 'iban', 'bearer', 'jwt',
    ];

    private const array SENSITIVE_TOKENS = [
        'pass', 'pwd', 'passcode', 'pin', 'otp', 'totp', 'auth', 'sig', 'key',
        '2fa', 'mfa', 'cvv', 'cvc', 'ssn', 'iban', 'jwt', 'card', 'credit',
    ];

    private const int MAX_DEPTH = 8;
    private const int MAX_STRING_LENGTH = 200;
    private const int MAX_KEY_LENGTH = 100;
    private const int MAX_ARRAY_ITEMS = 100;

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
        $isList = array_is_list($data);

        foreach (array_keys($data) as $key) {
            /** @var mixed $value */
            $value = $data[$key] ?? null;

            if ($items >= self::MAX_ARRAY_ITEMS) {
                if ($isList) {
                    $redacted[] = '[ITEM_LIMIT_REACHED]';
                } else {
                    $redacted['_truncated'] = '[ITEM_LIMIT_REACHED]';
                }

                break;
            }

            $items++;
            $plainKey = is_string($key) ? $key : (string) $key;
            $redactionKey = is_int($key) ? $key : self::capKey($plainKey);

            if (self::isSensitiveKey($plainKey)) {
                $redacted[$redactionKey] = '[REDACTED]';

                continue;
            }

            if (is_array($value)) {
                $redacted[$redactionKey] = self::redact($value, $depth + 1);

                continue;
            }

            if (is_object($value)) {
                $redacted[$redactionKey] = '[OBJECT ' . $value::class . ']';

                continue;
            }

            if (is_string($value)) {
                $redacted[$redactionKey] = self::truncate($value);

                continue;
            }

            if (is_int($value) || is_float($value) || is_bool($value) || $value === null) {
                $redacted[$redactionKey] = $value;

                continue;
            }

            $redacted[$redactionKey] = '[UNSUPPORTED]';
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

        $tokens = preg_split('/(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|[^A-Za-z0-9]+/', $key, -1, PREG_SPLIT_NO_EMPTY);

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

    private static function capKey(string $key): string
    {
        if (strlen($key) <= self::MAX_KEY_LENGTH) {
            return $key;
        }

        $short = mb_check_encoding($key, 'UTF-8')
            ? mb_substr($key, 0, self::MAX_KEY_LENGTH, 'UTF-8')
            : substr($key, 0, self::MAX_KEY_LENGTH);

        return $short . '...';
    }

    private static function truncate(string $value): string
    {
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
