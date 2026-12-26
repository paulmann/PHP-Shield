<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests\Support;

use Deynekin\PhpShield\RateLimiting\StrictRateLimiterInterface;

/**
 * Controllable rate limiter for tests.
 */
final class FakeRateLimiter implements StrictRateLimiterInterface
{
    public int $calls = 0;

    public ?\Throwable $failure = null;

    public function __construct(public bool $allow = true)
    {
    }

    #[\Override]
    public function allow(string $key, int $limit, int $windowSeconds): bool
    {
        $this->calls++;

        if ($this->failure !== null) {
            throw $this->failure;
        }

        return $this->allow;
    }

    #[\Override]
    public function allowStrict(string $key, int $limit, int $windowSeconds): bool
    {
        return $this->allow($key, $limit, $windowSeconds);
    }

    #[\Override]
    public function getRemaining(string $key, int $limit, int $windowSeconds): int
    {
        return $this->allow ? $limit : 0;
    }
}
