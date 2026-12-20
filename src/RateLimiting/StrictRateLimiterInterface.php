<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\RateLimiting;

/**
 * Optional fail-closed capability for security-sensitive login throttles.
 *
 * allow() keeps the request-path contract (fail open on a backend outage).
 * allowStrict() reports the same decision but lets backend exceptions escape,
 * so the admin dashboard can deny a login and log the outage.
 */
interface StrictRateLimiterInterface extends RateLimiterInterface
{
    public function allowStrict(string $key, int $limit, int $windowSeconds): bool;
}
