<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

interface RateLimiterInterface
{
    /**
     * Check if the request is allowed and consume one unit when allowed.
     * Returns true if under the limit. Implementations should be atomic where
     * possible; backend failures must fail open (return true) and be logged.
     */
    public function allow(string $key, int $limit, int $windowSeconds): bool;

    /**
     * Remaining allowance in the current window (0 or greater).
     */
    public function getRemaining(string $key, int $limit, int $windowSeconds): int;
}
