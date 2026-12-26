<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

/**
 * URL path allowlist matcher (Wordfence-style whitelisted URLs).
 *
 * A pattern without `*` matches the exact path; `*` matches any sequence of
 * characters (including `/`). Paths are compared case-sensitively.
 */
final class PathMatcher
{
    /**
     * @var list<string>
     */
    private readonly array $patterns;

    /**
     * @var list<string>
     */
    private readonly array $regexes;

    /**
     * @param list<string> $patterns
     */
    public function __construct(array $patterns = [])
    {
        $clean = [];
        $regexes = [];

        foreach ($patterns as $pattern) {
            $pattern = trim($pattern);

            if ($pattern === '') {
                continue;
            }

            $normalized = self::normalizePattern($pattern);
            $clean[] = $normalized;
            $regexes[] = '#^' . str_replace('\*', '.*', preg_quote($normalized, '#')) . '$#D';
        }

        $this->patterns = $clean;
        $this->regexes = $regexes;
    }

    public function isEmpty(): bool
    {
        return $this->patterns === [];
    }

    /**
     * @return list<string>
     */
    public function patterns(): array
    {
        return $this->patterns;
    }

    public function matches(string $path): bool
    {
        if (str_contains($path, '//') || str_contains($path, '\\') || str_contains($path, '%')
            || preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
            return false;
        }

        $path = self::normalizePath($path);

        if (!self::isCanonicalPath($path)) {
            return false;
        }

        foreach ($this->regexes as $regex) {
            if (self::matchesRegex($regex, $path)) {
                return true;
            }
        }

        return false;
    }

    private static function matchesRegex(string $regex, string $path): bool
    {
        if ($regex === '') {
            return false;
        }

        return preg_match($regex, $path) === 1;
    }

    /**
     * Match a raw REQUEST_URI without letting encoded or dot-segment paths
     * inherit a whitelist decision from a differently parsed path.
     */
    public function matchesRequestUri(string $requestUri): bool
    {
        if ($requestUri === '' || $requestUri[0] !== '/' || str_starts_with($requestUri, '//')) {
            return false;
        }

        $rawPath = explode('?', $requestUri, 2)[0];

        if (str_contains($rawPath, '#') || str_contains($rawPath, '\\') || str_contains($rawPath, '%')
            || preg_match('/[\x00-\x1F\x7F]/', $rawPath) === 1) {
            return false;
        }

        return $this->matches($rawPath);
    }

    public static function extractPath(string $requestUri): string
    {
        $path = parse_url($requestUri, PHP_URL_PATH);

        if ($path === false) {
            return '';
        }

        if (!is_string($path) || $path === '') {
            return '/';
        }

        $path = self::normalizePath($path);

        return self::isCanonicalPath($path) ? $path : '';
    }

    private static function normalizePath(string $path): string
    {
        return '/' . ltrim($path, '/');
    }

    private static function normalizePattern(string $pattern): string
    {
        return '/' . ltrim($pattern, '/');
    }

    private static function isCanonicalPath(string $path): bool
    {
        if ($path === '' || $path[0] !== '/' || str_contains($path, '//') || str_contains($path, '\\')
            || str_contains($path, '%') || preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
            return false;
        }

        foreach (explode('/', ltrim($path, '/')) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return false;
            }
        }

        return true;
    }
}
