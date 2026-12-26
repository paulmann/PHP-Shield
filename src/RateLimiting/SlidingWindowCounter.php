<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

/**
 * Weighted two-bucket sliding-window arithmetic shared by the rate limiters.
 *
 * The previous bucket's hits are weighted by the fraction of the window still
 * remaining; at a window boundary the weight is 1, so a full previous bucket
 * does not give the caller a second full allowance.
 */
final class SlidingWindowCounter
{
    public static function windowStart(int $now, int $windowSeconds): int
    {
        $windowSeconds = max(1, $windowSeconds);

        return $now - ($now % $windowSeconds);
    }

    public static function weightedHits(
        int $currentHits,
        int $previousHits,
        int $windowSeconds,
        int $elapsedSeconds
    ): float {
        $windowSeconds = max(1, $windowSeconds);
        $elapsedSeconds = max(0, min($windowSeconds, $elapsedSeconds));

        $current = (float) $currentHits;
        $previous = (float) $previousHits;
        $weight = (float) ($windowSeconds - $elapsedSeconds) / (float) $windowSeconds;

        return $current + $previous * $weight;
    }

    public static function allows(
        int $currentHits,
        int $previousHits,
        int $windowSeconds,
        int $elapsedSeconds,
        int $limit
    ): bool {
        if ($limit <= 0) {
            return false;
        }

        $windowSeconds = max(1, $windowSeconds);
        $elapsedSeconds = max(0, min($windowSeconds, $elapsedSeconds));

        // Integer form of current + previous * (window - elapsed) / window <= limit.
        return $currentHits * $windowSeconds + $previousHits * ($windowSeconds - $elapsedSeconds)
            <= $limit * $windowSeconds;
    }

    public static function remaining(
        int $currentHits,
        int $previousHits,
        int $windowSeconds,
        int $elapsedSeconds,
        int $limit
    ): int {
        if ($limit <= 0) {
            return 0;
        }

        $windowSeconds = max(1, $windowSeconds);
        $elapsedSeconds = max(0, min($windowSeconds, $elapsedSeconds));
        $available = $limit * $windowSeconds
            - $currentHits * $windowSeconds
            - $previousHits * ($windowSeconds - $elapsedSeconds);

        return $available > 0 ? intdiv($available, $windowSeconds) : 0;
    }
}
