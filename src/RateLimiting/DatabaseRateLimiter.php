<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

/**
 * Sliding-window counter rate limiter on MySQL.
 *
 * Each request atomically increments a row keyed by the rate key and the
 * current window bucket. The previous bucket is weighted by the time left in
 * the current window (weighted two-bucket approximation), so crossing a window
 * boundary no longer grants a second full allowance. Old buckets are removed
 * by prune().
 */
class DatabaseRateLimiter implements RateLimiterInterface, StrictRateLimiterInterface
{
    private const string TABLE = 'php_shield_rate_counters';

    private const int MAX_KEY_LENGTH = 191;

    public function __construct(
        private readonly \mysqli $db,
        private readonly bool $autoMigrate = true
    ) {
        if ($this->autoMigrate) {
            $this->ensureTable();
        }
    }

    #[\Override]
    public function allow(string $key, int $limit, int $windowSeconds): bool
    {
        try {
            return $this->consume($key, $limit, $windowSeconds);
        } catch (\Throwable $exception) {
            error_log('PHP-Shield DatabaseRateLimiter: ' . $exception->getMessage());

            // Fail open: a database problem must not block every visitor.
            return true;
        }
    }

    #[\Override]
    public function allowStrict(string $key, int $limit, int $windowSeconds): bool
    {
        return $this->consume($key, $limit, $windowSeconds);
    }

    private function consume(string $key, int $limit, int $windowSeconds): bool
    {
        $windowSeconds = max(1, $windowSeconds);
        $now = time();
        $windowStart = SlidingWindowCounter::windowStart($now, $windowSeconds);
        $previousStart = $windowStart - $windowSeconds;
        $currentKey = $this->bucketKey($key, $windowStart);
        $previousKey = $this->bucketKey($key, $previousStart);

        $this->recordHit($currentKey, $windowStart);
        $current = $this->hits($currentKey, $windowStart);
        $previous = $this->hits($previousKey, $previousStart);

        return SlidingWindowCounter::allows(
            $current,
            $previous,
            $windowSeconds,
            $now - $windowStart,
            $limit
        );
    }

    #[\Override]
    public function getRemaining(string $key, int $limit, int $windowSeconds): int
    {
        $windowSeconds = max(1, $windowSeconds);
        $now = time();
        $windowStart = SlidingWindowCounter::windowStart($now, $windowSeconds);
        $previousStart = $windowStart - $windowSeconds;

        try {
            $current = $this->hits($this->bucketKey($key, $windowStart), $windowStart);
            $previous = $this->hits($this->bucketKey($key, $previousStart), $previousStart);
        } catch (\Throwable $exception) {
            error_log('PHP-Shield DatabaseRateLimiter: ' . $exception->getMessage());

            return max(0, $limit);
        }

        return SlidingWindowCounter::remaining(
            $current,
            $previous,
            $windowSeconds,
            $now - $windowStart,
            $limit
        );
    }

    /**
     * Delete counters whose window started before the given age.
     *
     * @return int number of deleted rows, 0 when the statement failed
     */
    public function prune(int $olderThanSeconds = 172800): int
    {
        $cutoff = time() - max(60, $olderThanSeconds);

        try {
            $stmt = $this->db->prepare('DELETE FROM ' . self::TABLE . ' WHERE window_start < ?');

            if ($stmt === false) {
                return 0;
            }

            $stmt->bind_param('i', $cutoff);

            if (!$stmt->execute()) {
                $stmt->close();

                return 0;
            }

            $deleted = max(0, (int) $stmt->affected_rows);
            $stmt->close();

            return $deleted;
        } catch (\mysqli_sql_exception $exception) {
            error_log('PHP-Shield DatabaseRateLimiter: ' . $exception->getMessage());

            return 0;
        }
    }

    private function recordHit(string $bucketKey, int $windowStart): void
    {
        try {
            $stmt = $this->db->prepare(
                'INSERT INTO ' . self::TABLE . ' (rate_key, window_start, hits, updated_at)
                 VALUES (?, ?, 1, NOW())
                 ON DUPLICATE KEY UPDATE hits = hits + 1, updated_at = NOW()'
            );

            if ($stmt === false) {
                throw new \RuntimeException('Could not prepare the rate-counter statement.');
            }

            $stmt->bind_param('si', $bucketKey, $windowStart);

            if (!$stmt->execute()) {
                $stmt->close();
                throw new \RuntimeException('Rate counter write failed.');
            }

            $stmt->close();
        } catch (\mysqli_sql_exception $exception) {
            throw new \RuntimeException('Rate counter write failed: ' . $exception->getMessage(), 0, $exception);
        }
    }

    private function hits(string $bucketKey, int $windowStart): int
    {
        try {
            $stmt = $this->db->prepare(
                'SELECT hits FROM ' . self::TABLE . ' WHERE rate_key = ? AND window_start = ? LIMIT 1'
            );

            if ($stmt === false) {
                throw new \RuntimeException('Could not prepare the rate-counter lookup.');
            }

            $stmt->bind_param('si', $bucketKey, $windowStart);

            if (!$stmt->execute()) {
                $stmt->close();
                throw new \RuntimeException('Rate counter lookup failed.');
            }

            $stmt->bind_result($hits);
            $fetched = $stmt->fetch();
            $stmt->close();

            if (!$fetched) {
                return 0;
            }

            if (!is_int($hits) && !is_numeric($hits)) {
                throw new \RuntimeException('Rate counter row is malformed.');
            }

            return (int) $hits;
        } catch (\mysqli_sql_exception $exception) {
            throw new \RuntimeException('Rate counter read failed: ' . $exception->getMessage(), 0, $exception);
        }
    }

    private function bucketKey(string $key, int $windowStart): string
    {
        return $this->storageKey($key . ':' . $windowStart);
    }

    private function storageKey(string $key): string
    {
        return strlen($key) > self::MAX_KEY_LENGTH ? 'h:' . hash('sha256', $key) : $key;
    }

    private function ensureTable(): void
    {
        try {
            $this->db->query(
                'CREATE TABLE IF NOT EXISTS ' . self::TABLE . ' (
                    rate_key VARCHAR(191) NOT NULL PRIMARY KEY,
                    window_start BIGINT UNSIGNED NOT NULL,
                    hits INT UNSIGNED NOT NULL DEFAULT 0,
                    updated_at DATETIME NOT NULL,
                    KEY idx_window_start (window_start)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
            );
        } catch (\mysqli_sql_exception $exception) {
            error_log('PHP-Shield DatabaseRateLimiter: ' . $exception->getMessage());
        }
    }
}
