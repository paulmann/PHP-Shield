<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

use Redis;
use RedisException;

/**
 * Production-grade rate limiter using Redis.
 * Atomic INCR + EXPIRE. Recommended for high-traffic applications.
 */
class RedisRateLimiter implements RateLimiterInterface, StrictRateLimiterInterface
{
    public function __construct(
        private readonly Redis $redis,
        private readonly string $prefix = 'phpshield:rl:'
    ) {
    }

    public function allow(string $key, int $limit, int $windowSeconds): bool
    {
        try {
            return $this->consume($key, $limit, $windowSeconds);
        } catch (RedisException $exception) {
            // Fail open: a Redis outage must not block every visitor.
            error_log('PHP-Shield RedisRateLimiter error: ' . $exception->getMessage());

            return true;
        } catch (\RuntimeException $exception) {
            error_log('PHP-Shield RedisRateLimiter error: ' . $exception->getMessage());

            return true;
        }
    }

    public function allowStrict(string $key, int $limit, int $windowSeconds): bool
    {
        return $this->consume($key, $limit, $windowSeconds);
    }

    private function consume(string $key, int $limit, int $windowSeconds): bool
    {
        $fullKey = $this->prefix . $key;
        $windowSeconds = max(1, $windowSeconds);

        $current = $this->redis->incr($fullKey);

        if (!is_int($current)) {
            throw new \RuntimeException('INCR returned a non-integer result.');
        }

        if ($current === 1) {
            $this->redis->expire($fullKey, $windowSeconds);
        } elseif ($this->redis->ttl($fullKey) === -1) {
            // Safety: the key exists without a TTL, so it would never expire.
            $this->redis->expire($fullKey, $windowSeconds);
        }

        return $current <= $limit;
    }

    public function getRemaining(string $key, int $limit, int $windowSeconds): int
    {
        $fullKey = $this->prefix . $key;

        try {
            $current = $this->redis->get($fullKey);

            if (is_int($current)) {
                return max(0, $limit - $current);
            }

            if (is_string($current) && is_numeric($current)) {
                return max(0, $limit - (int) $current);
            }

            return $limit;
        } catch (RedisException $exception) {
            return $limit;
        }
    }

    public function reset(string $key): void
    {
        $this->redis->del($this->prefix . $key);
    }
}
