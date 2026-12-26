<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

use Throwable;

/**
 * Have I Been Pwned k-anonymity password check (the plaintext never leaves
 * the process; only the first five hex characters of SHA-1 are sent).
 *
 * Returns null on a transport or provider error so the caller can fail open.
 */
final class BreachedPasswordChecker
{
    private const string ENDPOINT = 'https://api.pwnedpasswords.com/range/';

    public function __construct(
        private readonly HttpTransportInterface $transport,
        private readonly ?ReputationCacheInterface $cache = null,
        private readonly float $timeout = 2.0,
        private readonly int $cacheTtl = 86400
    ) {
    }

    public function isBreached(string $password): ?bool
    {
        if ($password === '') {
            return false;
        }

        $hash = strtoupper(sha1($password)); // NOSONAR: the HIBP k-anonymity API requires SHA-1 prefixes by protocol
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);
        $body = $this->rangeBody($prefix);

        if ($body === null) {
            return null;
        }

        $lines = preg_split('/\r\n|\r|\n/', $body);

        if (!is_array($lines)) {
            return null;
        }

        foreach ($lines as $line) {
            $line = trim($line);

            if ($line === '') {
                continue;
            }

            $parts = explode(':', $line, 2);

            if (count($parts) !== 2) {
                continue;
            }

            if (hash_equals($suffix, strtoupper(trim($parts[0])))) {
                return (int) trim($parts[1]) > 0;
            }
        }

        return false;
    }

    private function rangeBody(string $prefix): ?string
    {
        $cacheKey = 'pwned:' . $prefix;

        if ($this->cache !== null) {
            try {
                /** @var mixed $cached */
                $cached = $this->cache->get($cacheKey);

                if (is_string($cached) && $cached !== '') {
                    return $cached;
                }
            } catch (Throwable) {
            }
        }

        try {
            $response = $this->transport->get(
                self::ENDPOINT . $prefix,
                ['Add-Padding' => 'true', 'User-Agent' => 'PHP-Shield'],
                $this->timeout
            );
        } catch (Throwable) {
            return null;
        }

        if ($response['status'] !== 200) {
            return null;
        }

        $body = $response['body'];

        if (!self::isValidRangeBody($body)) {
            return null;
        }

        if ($this->cache !== null) {
            try {
                $this->cache->set($cacheKey, $body, max(1, $this->cacheTtl));
            } catch (Throwable) {
            }
        }

        return $body;
    }

    private static function isValidRangeBody(string $body): bool
    {
        if (trim($body) === '') {
            return false;
        }

        $lines = preg_split('/\r\n|\r|\n/', $body);

        if (!is_array($lines)) {
            return false;
        }

        $valid = 0;

        foreach ($lines as $line) {
            $line = trim($line);

            if ($line === '') {
                continue;
            }

            if (preg_match('/^[0-9A-Fa-f]{35}:\d+$/', $line) !== 1) {
                return false;
            }

            $valid++;
        }

        return $valid > 0;
    }
}
