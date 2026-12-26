<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

use Deynekin\PhpShield\Exception\ConfigurationException;

class SecurityHeaders
{
    /**
     * Recommended defaults. Strict-Transport-Security is deliberately absent:
     * send it yourself once you know the site is HTTPS only.
     *
     * @var array<string, string>
     */
    private const array DEFAULTS = [
        'X-Content-Type-Options' => 'nosniff',
        'X-Frame-Options' => 'SAMEORIGIN',
        'X-XSS-Protection' => '0', // modern browsers ignore this; CSP is preferred
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
        'Permissions-Policy' => 'geolocation=(), microphone=(), camera=()',
        'Content-Security-Policy' => "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
    ];

    /**
     * Build the header list without emitting anything.
     *
     * @param array<string, string> $overrides
     * @return array<string, string>
     */
    public static function build(array $overrides = []): array
    {
        $headers = [];
        $canonical = [];

        foreach (self::DEFAULTS as $name => $value) {
            $headers[$name] = $value;
            $canonical[strtolower($name)] = $name;
        }

        foreach ($overrides as $name => $value) {
            [$headerName, $headerValue] = self::validateHeader($name, $value);
            $lower = strtolower($headerName);

            if (isset($canonical[$lower])) {
                $headers[$canonical[$lower]] = $headerValue;

                continue;
            }

            $headers[$headerName] = $headerValue;
            $canonical[$lower] = $headerName;
        }

        return $headers;
    }

    /**
     * @return array{0: string, 1: string}
     */
    private static function validateHeader(mixed $name, mixed $value): array
    {
        if (!is_string($name) || preg_match('/^[A-Za-z0-9!#$%&\'*+.^_`|~-]+\z/', $name) !== 1) {
            throw new ConfigurationException('Invalid header name: ' . (is_string($name) ? "'{$name}'" : get_debug_type($name)) . '.');
        }

        if (!is_string($value)) {
            throw new ConfigurationException("Header '{$name}' must be a string.");
        }

        if (preg_match('/[\r\n\0]/', $value) === 1) {
            throw new ConfigurationException("Header '{$name}' contains a line break.");
        }

        return [$name, $value];
    }

    /**
     * Send the recommended security headers.
     * Call this early in the request, before any output.
     *
     * @param array<string, string> $overrides
     */
    public static function send(array $overrides = []): void
    {
        if (headers_sent()) {
            return;
        }

        foreach (self::build($overrides) as $name => $value) {
            header($name . ': ' . $value);
        }
    }
}
