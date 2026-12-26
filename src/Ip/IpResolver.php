<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

use Deynekin\PhpShield\Exception\ConfigurationException;

/**
 * Safely resolves the client IP address.
 *
 * Forwarded headers are honoured only when the direct peer is a configured
 * trusted proxy, and the chain is walked from right to left: entries appended
 * by our own proxies are trustworthy, anything further left is client supplied.
 * Reading the left-most entry instead would let any client choose its own IP.
 *
 * X-Real-IP is a fallback used only when X-Forwarded-For is absent. An edge
 * proxy must overwrite X-Real-IP rather than append or pass it through; the
 * standard append model for X-Forwarded-For is handled by the walk above.
 */
class IpResolver
{
    private const string HEADER_FORWARDED_FOR = 'HTTP_X_FORWARDED_FOR';
    private const string HEADER_REAL_IP = 'HTTP_X_REAL_IP';
    private const string UNKNOWN_IP = '0.0.0.0';

    /**
     * @var list<string>
     */
    private readonly array $trustedProxies;

    /**
     * @param list<string> $trustedProxies
     */
    public function __construct(array $trustedProxies = [])
    {
        $normalized = [];

        foreach ($trustedProxies as $range) {
            $range = trim($range);

            if (!CidrMatcher::isValidRange($range)) {
                throw new ConfigurationException(
                    "Configuration key 'trusted_proxies' contains an invalid address or CIDR range: '{$range}'."
                );
            }

            $canonical = self::canonicalizeRange($range);

            if (CidrMatcher::isWildcardRange($canonical)) {
                throw new ConfigurationException(
                    "Configuration key 'trusted_proxies' must not contain the catch-all range '{$range}'."
                );
            }

            $normalized[] = $canonical;
        }

        $this->trustedProxies = $normalized;
    }

    private static function canonicalizeRange(string $range): string
    {
        if (!str_contains($range, '/')) {
            $packed = @inet_pton($range);

            if ($packed === false) {
                return $range;
            }

            $canonical = @inet_ntop($packed);

            return $canonical !== false ? $canonical : $range;
        }

        $parts = explode('/', $range, 2);

        if (count($parts) !== 2) {
            return $range;
        }

        $packed = @inet_pton(trim($parts[0]));

        if ($packed === false) {
            return $range;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $bits = (int) $parts[1];

            if ($bits >= 96) {
                $mapped = @inet_ntop(substr($packed, 12));

                return ($mapped !== false ? $mapped : trim($parts[0])) . '/' . ($bits - 96);
            }

            throw new ConfigurationException(
                "Configuration key 'trusted_proxies' contains an IPv4-mapped range shorter than /96: '{$range}'."
            );
        }

        $canonical = @inet_ntop($packed);

        return ($canonical !== false ? $canonical : trim($parts[0])) . '/' . trim($parts[1]);
    }

    /**
     * @param array<string, mixed> $server
     */
    public function resolve(array $server): string
    {
        $remoteAddr = $this->normalize($this->read($server, 'REMOTE_ADDR'));

        if (!$this->isTrustedProxy($remoteAddr)) {
            return $this->asValidIp($remoteAddr);
        }

        $chain = $this->forwardedChain($server);

        if ($chain !== []) {
            return $this->resolveForwardedChain($chain, $remoteAddr);
        }

        return $this->realIpFallback($server) ?? $this->asValidIp($remoteAddr);
    }

    /**
     * @param array<string, mixed> $server
     * @return list<string>
     */
    private function forwardedChain(array $server): array
    {
        $raw = $this->read($server, self::HEADER_FORWARDED_FOR);

        if (trim($raw) === '') {
            return [];
        }

        $chain = [];

        foreach (explode(',', $raw) as $part) {
            // Keep malformed and empty entries: they are not trusted hops and
            // must stop the right-to-left walk instead of being silently skipped.
            $chain[] = $this->normalize($part);
        }

        return $chain;
    }

    /**
     * Walk the chain right to left. An address is accepted only when every
     * hop to its right is a trusted proxy. If a malformed hop sits to the
     * right of a candidate, the chain cannot be trusted and REMOTE_ADDR wins.
     *
     * @param list<string> $chain
     */
    private function resolveForwardedChain(array $chain, string $remoteAddr): string
    {
        for ($i = count($chain) - 1; $i >= 0; $i--) {
            $hop = $chain[$i];

            if (filter_var($hop, FILTER_VALIDATE_IP) === false) {
                return $this->asValidIp($remoteAddr);
            }

            if (!$this->isTrustedProxy($hop)) {
                return $hop;
            }
        }

        // Every hop is a trusted proxy: the left-most entry is our best guess.
        return $chain[0];
    }

    /**
     * @param array<string, mixed> $server
     */
    private function read(array $server, string $key): string
    {
        if (isset($server[$key]) && is_string($server[$key])) {
            return $server[$key];
        }

        if (isset($server[$key]) && is_int($server[$key])) {
            return (string) $server[$key];
        }

        return '';
    }

    private function isTrustedProxy(string $ip): bool
    {
        return $this->trustedProxies !== [] && CidrMatcher::isTrusted($ip, $this->trustedProxies);
    }

    /**
     * @param array<string, mixed> $server
     */
    private function realIpFallback(array $server): ?string
    {
        $realIp = $this->normalize($this->read($server, self::HEADER_REAL_IP));

        return filter_var($realIp, FILTER_VALIDATE_IP) !== false ? $realIp : null;
    }

    private function asValidIp(string $ip): string
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : self::UNKNOWN_IP;
    }

    private function normalize(string $ip): string
    {
        $ip = trim($ip);

        // Strip brackets and an optional port from [IPv6]:port entries.
        if (str_starts_with($ip, '[') && preg_match('/^\[([^\]]+)\](?::\d+)?$/', $ip, $bracketed) === 1) {
            $ip = $bracketed[1];
        }

        $ip = trim($ip, " \t\n\r\0\x0B\"'");

        // Strip an IPv6 zone identifier, e.g. fe80::1%eth0
        if (str_contains($ip, '%')) {
            $ip = explode('%', $ip, 2)[0];
        }

        // Strip an IPv4 port, e.g. 203.0.113.5:5678 (IPv6 has several colons)
        if (substr_count($ip, ':') === 1 && preg_match('/^(?<address>[0-9.]+):\d+$/', $ip, $matches) === 1) {
            $ip = $matches['address'];
        }

        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return $ip;
        }

        $packed = @inet_pton($ip);

        if ($packed === false) {
            return $ip;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $mapped = @inet_ntop(substr($packed, 12));

            return $mapped !== false ? $mapped : $ip;
        }

        $canonical = @inet_ntop($packed);

        return $canonical !== false ? $canonical : $ip;
    }
}
