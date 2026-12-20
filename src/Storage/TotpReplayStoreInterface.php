<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Storage;

/**
 * Optional capability: remember the highest accepted TOTP time-step per secret.
 *
 * Implementations must make claimTotpCounter() atomic; returning true means
 * the caller now owns that counter and every counter <= it is spent.
 */
interface TotpReplayStoreInterface
{
    public function claimTotpCounter(string $secret, int $counter): bool;

    public function lastUsedTotpCounter(string $secret): ?int;
}
