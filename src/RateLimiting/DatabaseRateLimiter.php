<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

/**
 * Fixed-window counter rate limiter on MySQL.
 *
 * One row per key holds the current window start and hit count, updated with
 * a single atomic INSERT ... ON DUPLICATE KEY UPDATE, so the table stays
 * small instead of growing by one row per request. Suitable for low and
 * medium traffic; use RedisRateLimiter for high concurrency.
 *
 * Rows are never removed automatically: schedule prune() (or the SQL in
 * migrations/schema.sql) so expired windows do not accumulate.
 */
class DatabaseRateLimiter implements RateLimiterInterface, StrictRateLimiterInterface
{
    private const TABLE = 'php_shield_rate_counters';

    private const MAX_KEY_LENGTH = 191;

    public function __construct(
        private readonly \mysqli $db,
        private readonly bool $autoMigrate = true
    ) {
        if ($this->autoMigrate) {
            $this->ensureTable();
        }
    }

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

    public function allowStrict(string $key, int $limit, int $windowSeconds): bool
    {
        return $this->consume($key, $limit, $windowSeconds);
    }

    private function consume(string $key, int $limit, int $windowSeconds): bool
    {
        $limit = max(1, $limit);
        $windowSeconds = max(1, $windowSeconds);
        $now = time();
        $windowStart = $now - ($now % $windowSeconds);
        $storageKey = $this->storageKey($key);

        $stmt = $this->db->prepare(
            'INSERT INTO ' . self::TABLE . ' (rate_key, window_start, hits, updated_at)
             VALUES (?, ?, 1, NOW())
             ON DUPLICATE KEY UPDATE
                 hits = IF(window_start = VALUES(window_start), hits + 1, 1),
                 window_start = VALUES(window_start),
                 updated_at = NOW()'
        );

        if ($stmt === false) {
            throw new \RuntimeException('Could not prepare the rate-counter statement.');
        }

        $stmt->bind_param('si', $storageKey, $windowStart);
        $stmt->execute();
        $stmt->close();

        $hits = $this->currentHits($storageKey, $windowStart);

        if ($hits === null) {
            throw new \RuntimeException('Could not read the rate counter.');
        }

        return $hits <= $limit;
    }

    public function getRemaining(string $key, int $limit, int $windowSeconds): int
    {
        $windowSeconds = max(1, $windowSeconds);
        $now = time();
        $windowStart = $now - ($now % $windowSeconds);
        $hits = $this->currentHits($this->storageKey($key), $windowStart);

        return max(0, $limit - ($hits ?? 0));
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
            $stmt->execute();
            $deleted = (int) $stmt->affected_rows;
            $stmt->close();

            return max(0, $deleted);
        } catch (\mysqli_sql_exception $exception) {
            error_log('PHP-Shield DatabaseRateLimiter: ' . $exception->getMessage());

            return 0;
        }
    }

    private function currentHits(string $key, int $windowStart): ?int
    {
        try {
            $stmt = $this->db->prepare(
                'SELECT hits FROM ' . self::TABLE . ' WHERE rate_key = ? AND window_start = ? LIMIT 1'
            );

            if ($stmt === false) {
                return null;
            }

            $stmt->bind_param('si', $key, $windowStart);
            $stmt->execute();
            $result = $stmt->get_result();

            if (!$result instanceof \mysqli_result) {
                $stmt->close();

                return null;
            }

            $row = $result->fetch_assoc();
            $stmt->close();

            return is_array($row) && isset($row['hits']) && is_numeric($row['hits']) ? (int) $row['hits'] : null;
        } catch (\mysqli_sql_exception $exception) {
            error_log('PHP-Shield DatabaseRateLimiter: ' . $exception->getMessage());

            return null;
        }
    }

    private function storageKey(string $key): string
    {
        return strlen($key) > self::MAX_KEY_LENGTH ? 'h:' . sha1($key) : $key;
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
