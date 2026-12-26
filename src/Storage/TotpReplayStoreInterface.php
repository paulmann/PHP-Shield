<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Storage;

/**
 * Optional capability: remember the highest accepted TOTP time-step per secret.
 *
 * Implementations must make claimTotpCounter() atomic; returning true means
 * the caller now owns that counter and every counter <= it is spent.
 * $secret is the caller's raw base32 secret and must be hashed before storage,
 * never persisted or logged verbatim.
 */
interface TotpReplayStoreInterface
{
    /**
     * Claim $counter if it is greater than the last accepted counter (or if
     * none was accepted yet; a stored initial value of 0 is valid and must
     * accept counter 0 on first use).
     */
    public function claimTotpCounter(string $secret, int $counter): bool;

    /**
     * Return the last accepted counter, or null when the secret was never seen.
     */
    public function lastUsedTotpCounter(string $secret): ?int;
}
