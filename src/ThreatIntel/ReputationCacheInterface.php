<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

/**
 * Small cache contract for reputation readings and circuit-breaker state.
 */
interface ReputationCacheInterface
{
    /**
     * Return the cached value, or null on a miss or a backend error.
     * Implementations should log storage failures and never throw from get().
     */
    public function get(string $key): mixed;

    /**
     * Store a value for $ttlSeconds; a backend error is logged and swallowed.
     */
    public function set(string $key, mixed $value, int $ttlSeconds): void;
}
