<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Storage;

/**
 * Optional capability: server-side admin login failure counter and lockout.
 *
 * A store implementing this interface lets the lockout survive a dropped
 * session cookie and makes it coherent across all workers. Implementations
 * should let backend errors escape; the admin login treats them as fail-closed.
 */
interface AdminLoginStoreInterface
{
    /**
     * Record one failed admin login and return the failure count in the
     * current window. A previous expired lockout starts a fresh window.
     */
    public function recordAdminLoginFailure(string $key, int $windowSeconds): int;

    /**
     * Seconds until the server-side lockout for this key expires; 0 if none.
     */
    public function adminLoginLockoutRemaining(string $key): int;

    public function lockAdminLogin(string $key, int $lockoutSeconds): void;

    public function clearAdminLoginFailures(string $key): void;
}
