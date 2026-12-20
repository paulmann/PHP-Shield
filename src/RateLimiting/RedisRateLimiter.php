<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

use Redis;
use RedisException;

/**
 * Production-grade sliding-window rate limiter using Redis.
 *
 * One hash per limiter key stores the current window start, its hit count and
 * the previous bucket. A Lua script updates the three fields and the TTL in a
 * single atomic operation; the previous bucket is weighted in PHP using the
 * shared SlidingWindowCounter arithmetic.
 */
class RedisRateLimiter implements RateLimiterInterface, StrictRateLimiterInterface
{
    private const WINDOW_SCRIPT = <<<'LUA'
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local kind = redis.call('TYPE', key)
if type(kind) == 'table' and kind.ok ~= 'hash' then
    redis.call('DEL', key)
end
local w = tonumber(redis.call('HGET', key, 'w') or '-1')
local c = tonumber(redis.call('HGET', key, 'c') or '0')
local p = tonumber(redis.call('HGET', key, 'p') or '0')
local current_start = now - (now % window)
if w ~= current_start then
    if w == current_start - window then
        p = c
    else
        p = 0
    end
    c = 0
    w = current_start
end
c = c + 1
redis.call('HSET', key, 'w', w, 'c', c, 'p', p)
redis.call('PEXPIRE', key, ttl)
return {c, p, w}
LUA;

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
        $windowSeconds = max(1, $windowSeconds);
        $now = time();
        $windowStart = SlidingWindowCounter::windowStart($now, $windowSeconds);
        $ttlMilliseconds = ($windowSeconds * 2 + 1) * 1000;
        $raw = $this->redis->eval(
            self::WINDOW_SCRIPT,
            [$this->prefix . $key, (string) $now, (string) $windowSeconds, (string) $ttlMilliseconds],
            1
        );

        if (!is_array($raw) || count($raw) < 3) {
            throw new \RuntimeException('Redis window script returned an unexpected result.');
        }

        $current = $this->scriptInt($raw[0]);
        $previous = $this->scriptInt($raw[1]);
        $bucketStart = $this->scriptInt($raw[2]);

        return SlidingWindowCounter::allows(
            $current,
            $previous,
            $windowSeconds,
            $now - $bucketStart,
            max(1, $limit)
        );
    }

    public function getRemaining(string $key, int $limit, int $windowSeconds): int
    {
        $windowSeconds = max(1, $windowSeconds);
        $now = time();
        $windowStart = SlidingWindowCounter::windowStart($now, $windowSeconds);

        try {
            $raw = $this->redis->hMGet($this->prefix . $key, ['w', 'c', 'p']);

            if (!is_array($raw)) {
                throw new \RuntimeException('Redis HGET returned an unexpected result.');
            }

            $storedStart = $this->scriptInt($raw['w'] ?? null, 0);
            $current = $this->scriptInt($raw['c'] ?? null, 0);
            $previous = $this->scriptInt($raw['p'] ?? null, 0);

            if ($storedStart !== $windowStart) {
                $previous = $storedStart === $windowStart - $windowSeconds ? $current : 0;
                $current = 0;
            }

            return SlidingWindowCounter::remaining(
                $current,
                $previous,
                $windowSeconds,
                $now - $windowStart,
                max(1, $limit)
            );
        } catch (RedisException $exception) {
            error_log('PHP-Shield RedisRateLimiter error: ' . $exception->getMessage());

            return max(0, $limit);
        } catch (\RuntimeException $exception) {
            error_log('PHP-Shield RedisRateLimiter error: ' . $exception->getMessage());

            return max(0, $limit);
        }
    }

    public function reset(string $key): void
    {
        $this->redis->del($this->prefix . $key);
    }

    private function scriptInt(mixed $value, ?int $default = null): int
    {
        if (is_int($value) && $value >= 0) {
            return $value;
        }

        if (is_string($value) && preg_match('/^\d+$/', $value) === 1) {
            return (int) $value;
        }

        if ($value === false || $value === null) {
            if ($default !== null) {
                return $default;
            }
        }

        throw new \RuntimeException('Redis window script returned a non-numeric field.');
    }
}
