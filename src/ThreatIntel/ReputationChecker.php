<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

use Deynekin\PhpShield\Exception\ThreatIntelException;
use Throwable;

/**
 * Turns one or more providers into a single "is this address known bad?" answer.
 *
 * Two modes, both safe on the request path:
 *
 *   - **async (default)** — `lookup()` never talks to the network. It answers
 *     from the cache and, on a miss, pushes the address into the queue for the
 *     worker (`tools/reputation-worker.php`, run from cron). The verdict for a
 *     new address therefore arrives with a later request, which is why the
 *     reputation layer is an addition to the local rules and not a blocker for
 *     the first visit.
 *   - **sync** — `lookup()` performs the call inline (bounded by `timeout`).
 *     Use it only for low-traffic endpoints or CLI tools.
 *
 * In both modes: answers are cached for `cacheTtl`; providers are tried in
 * order; `429` opens the advertised window; after `breakerFailures` consecutive
 * errors a provider is skipped for `breakerCooldown`; any failure means "no
 * data", never "block".
 */
final class ReputationChecker
{
    private const string CACHE_PREFIX = 'reputation:';

    private const string BREAKER_PREFIX = 'breaker:';

    private const string RATE_LIMIT_PREFIX = 'ratelimit:';

    private const string NO_OPINION_PREFIX = 'reputation:none:';

    /**
     * @param list<ReputationProviderInterface> $providers
     */
    public function __construct(
        private readonly array $providers,
        private readonly ReputationCacheInterface $cache,
        private readonly int $cacheTtl = 86400,
        private readonly int $breakerFailures = 5,
        private readonly int $breakerCooldown = 120,
        private readonly ?ReputationQueueInterface $queue = null,
        private readonly bool $async = false
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->providers !== [];
    }

    public function isAsync(): bool
    {
        return $this->async;
    }

    /**
     * @return list<string> provider names in priority order
     */
    public function providerNames(): array
    {
        $names = [];

        foreach ($this->providers as $provider) {
            $names[] = $provider->name();
        }

        return $names;
    }

    /**
     * Answer for the request path. Never performs a network call in async mode.
     */
    public function lookup(string $ip): ?IpReputation
    {
        if (!$this->isEnabled() || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $canonicalIp = self::canonicalIp($ip);

        try {
            $cached = $this->cachedAnswer($canonicalIp);

            if ($cached instanceof IpReputation) {
                return $cached;
            }

            if ($this->hasNoOpinion($canonicalIp)) {
                return null;
            }

            if ($this->async) {
                $this->queue?->push($canonicalIp);

                return null;
            }

            return $this->fetch($canonicalIp);
        } catch (Throwable $exception) {
            error_log('PHP-Shield ReputationChecker lookup failed: ' . $exception->getMessage());

            return null;
        }
    }

    /**
     * Ask the providers now and store the answer.
     *
     * Provider errors are swallowed: this is the method the request path uses
     * in sync mode, and a broken provider must never break a visitor.
     */
    public function fetch(string $ip): ?IpReputation
    {
        try {
            return $this->fetchOrThrow($ip);
        } catch (Throwable $exception) {
            return null;
        }
    }

    /**
     * Like fetch(), but a provider failure is reported to the caller.
     *
     * The worker uses this variant to decide between "no opinion" (drop the
     * address) and "could not ask" (keep it for a retry with backoff).
     *
     * @throws ThreatIntelException
     */
    public function fetchOrThrow(string $ip): ?IpReputation
    {
        if (!$this->isEnabled() || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $canonicalIp = self::canonicalIp($ip);
        $cached = $this->cachedAnswer($canonicalIp);

        if ($cached instanceof IpReputation) {
            return $cached;
        }

        if ($this->hasNoOpinion($canonicalIp)) {
            return null;
        }

        $now = time();
        $failure = null;
        $coolingDown = false;
        $attempted = false;
        $cooldownUntil = 0;

        foreach ($this->providers as $provider) {
            $name = $provider->name();
            $blockedUntil = max($this->breakerOpenUntil($name), $this->rateLimitedUntil($name));

            if ($blockedUntil > $now) {
                $coolingDown = true;
                $cooldownUntil = max($cooldownUntil, $blockedUntil);

                continue;
            }

            $attempted = true;

            try {
                $reputation = $provider->lookup($ip);
            } catch (ThreatIntelException $exception) {
                $this->registerFailure($name, $exception, $now);
                $failure ??= $exception;

                continue;
            } catch (Throwable $exception) {
                // A provider must never break the caller; keep it for a retry.
                error_log('PHP-Shield reputation provider "' . $name . '": ' . $exception->getMessage());
                $unavailable = ThreatIntelException::unavailable($name, $exception->getMessage());
                $this->registerFailure($name, $unavailable, $now);
                $failure ??= $unavailable;

                continue;
            }

            $this->resetFailures($name);

            if (!$reputation instanceof IpReputation) {
                continue;
            }

            $this->cache($name, $reputation, $canonicalIp);

            return $reputation;
        }

        if ($failure instanceof ThreatIntelException) {
            throw $failure;
        }

        if ($coolingDown && !$attempted) {
            throw ThreatIntelException::unavailable(
                'reputation',
                'every provider is cooling down after failures',
                max(1, $cooldownUntil - $now)
            );
        }

        if (!$coolingDown) {
            $this->cacheNoOpinion($canonicalIp);
        }

        return null;
    }

    public function queueSize(): int
    {
        return $this->queue?->size() ?? 0;
    }

    public function queue(): ?ReputationQueueInterface
    {
        return $this->queue;
    }

    private function cachedAnswer(string $ip): ?IpReputation
    {
        foreach ($this->providers as $provider) {
            $cached = $this->cache->get(self::CACHE_PREFIX . $provider->name() . ':' . $ip);

            if (!is_array($cached)) {
                continue;
            }

            $reputation = IpReputation::fromArray($cached);

            if ($reputation instanceof IpReputation) {
                return $reputation;
            }
        }

        return null;
    }

    private function cache(string $provider, IpReputation $reputation, string $cacheIp): void
    {
        $this->cache->set(
            self::CACHE_PREFIX . $provider . ':' . $cacheIp,
            $reputation->toArray(),
            max(1, $this->cacheTtl)
        );
    }

    private function hasNoOpinion(string $ip): bool
    {
        try {
            return $this->cache->get(self::NO_OPINION_PREFIX . $ip) === true;
        } catch (Throwable) {
            return false;
        }
    }

    private function cacheNoOpinion(string $ip): void
    {
        try {
            $this->cache->set(
                self::NO_OPINION_PREFIX . $ip,
                true,
                max(60, min($this->cacheTtl, 3600))
            );
        } catch (Throwable) {
        }
    }

    private static function canonicalIp(string $ip): string
    {
        $packed = @inet_pton($ip);

        if ($packed === false) {
            return $ip;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $mapped = @inet_ntop(substr($packed, 12));

            if ($mapped !== false) {
                return $mapped;
            }
        }

        $canonical = @inet_ntop($packed);

        return $canonical !== false ? $canonical : $ip;
    }

    private static function cacheInt(mixed $value): int
    {
        if (is_int($value)) {
            return max(0, $value);
        }

        if (is_float($value) && is_finite($value) && floor($value) === $value) {
            return max(0, (int) $value);
        }

        if (is_string($value) && preg_match('/^\d+$/', $value) === 1) {
            return (int) $value;
        }

        return 0;
    }

    private function registerFailure(string $provider, ThreatIntelException $exception, int $now): void
    {
        $retryAfter = $exception->getRetryAfter();

        if ($retryAfter > 0) {
            $this->cache->set(self::RATE_LIMIT_PREFIX . $provider, $now + $retryAfter, $retryAfter + 1);

            return;
        }

        $failures = $this->failureCount($provider) + 1;
        $this->cache->set(self::BREAKER_PREFIX . $provider . ':failures', $failures, max(60, $this->breakerCooldown * 4));

        if ($failures >= max(1, $this->breakerFailures)) {
            $this->cache->set(
                self::BREAKER_PREFIX . $provider . ':open_until',
                $now + max(1, $this->breakerCooldown),
                max(1, $this->breakerCooldown)
            );
        }
    }

    private function resetFailures(string $provider): void
    {
        $this->cache->set(self::BREAKER_PREFIX . $provider . ':failures', 0, 60);
    }

    private function failureCount(string $provider): int
    {
        return self::cacheInt($this->cache->get(self::BREAKER_PREFIX . $provider . ':failures'));
    }

    private function breakerOpenUntil(string $provider): int
    {
        return self::cacheInt($this->cache->get(self::BREAKER_PREFIX . $provider . ':open_until'));
    }

    private function rateLimitedUntil(string $provider): int
    {
        return self::cacheInt($this->cache->get(self::RATE_LIMIT_PREFIX . $provider));
    }
}
