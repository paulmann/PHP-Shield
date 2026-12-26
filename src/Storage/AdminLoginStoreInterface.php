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
     * Record one failed admin login and return the post-increment failure
     * count in the current window. A previous expired lockout starts a fresh
     * window.
     */
    public function recordAdminLoginFailure(string $key, int $windowSeconds): int;

    /**
     * Seconds until the server-side lockout for this key expires; 0 if none.
     */
    public function adminLoginLockoutRemaining(string $key): int;

    /**
     * Lock the key for the given number of seconds. Must also create the row
     * when the key has not been recorded yet.
     */
    public function lockAdminLogin(string $key, int $lockoutSeconds): void;

    /**
     * Clear both the failure counter and any active lockout for the key.
     */
    public function clearAdminLoginFailures(string $key): void;
}
