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
     * @param list<string> $patterns
     */
    public function __construct(array $patterns = [])
    {
        $clean = [];

        foreach ($patterns as $pattern) {
            $pattern = trim($pattern);

            if ($pattern === '') {
                continue;
            }

            $clean[] = self::normalizePattern($pattern);
        }

        $this->patterns = $clean;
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

        foreach ($this->patterns as $pattern) {
            $regex = '#^' . str_replace('\*', '.*', preg_quote($pattern, '#')) . '$#';

            if (preg_match($regex, $path) === 1) {
                return true;
            }
        }

        return false;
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

        if (!is_string($path) || $path === '') {
            return '/';
        }

        return self::normalizePath($path);
    }

    private static function normalizePath(string $path): string
    {
        $path = '/' . ltrim($path, '/');

        return $path === '//' ? '/' : $path;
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
