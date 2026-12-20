<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

use Closure;
use Deynekin\PhpShield\Exception\SsrfException;

/**
 * Rejects outbound URLs that resolve to loopback, private, link-local,
 * multicast or cloud-metadata addresses (SSRF protection).
 */
final class SsrfGuard
{
    private const array ALLOWED_SCHEMES = ['http', 'https'];

    private const array ALLOWED_PORTS = [80, 443];

    private const array BLOCKED_RANGES = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.0.0.0/24',
        '192.0.2.0/24',
        '192.168.0.0/16',
        '198.18.0.0/15',
        '198.51.100.0/24',
        '203.0.113.0/24',
        '224.0.0.0/4',
        '240.0.0.0/4',
        '::/128',
        '::1/128',
        'fc00::/7',
        'fe80::/10',
        'ff00::/8',
        '2001:db8::/32',
    ];

    private const array BLOCKED_HOST_SUFFIXES = ['localhost', '.localhost', '.local', '.internal', '.home.arpa'];

    /**
     * @param (Closure(string): list<string>)|null $resolver
     */
    public function __construct(private readonly ?Closure $resolver = null)
    {
    }

    public function assertSafeUrl(string $url): void
    {
        $this->resolveSafeUrl($url);
    }

    /**
     * Validate a URL and return its public resolved addresses so callers can
     * pin the connection to the addresses that were checked.
     *
     * @return list<string>
     */
    public function resolveSafeUrl(string $url): array
    {
        $parts = parse_url($url);

        if (!is_array($parts)) {
            throw new SsrfException('SSRF guard: malformed URL.');
        }

        $scheme = strtolower(is_string($parts['scheme'] ?? null) ? $parts['scheme'] : '');

        if (!in_array($scheme, self::ALLOWED_SCHEMES, true)) {
            throw new SsrfException('SSRF guard: only http and https URLs are allowed.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new SsrfException('SSRF guard: credentials in the URL are not allowed.');
        }

        $host = $parts['host'] ?? null;

        if (!is_string($host) || trim($host) === '') {
            throw new SsrfException('SSRF guard: URL has no host.');
        }

        $port = $parts['port'] ?? null;

        if (is_int($port) && !in_array($port, self::ALLOWED_PORTS, true)) {
            throw new SsrfException("SSRF guard: port {$port} is not allowed.");
        }

        return $this->resolvePublicAddresses($host);
    }

    public function isSafeUrl(string $url): bool
    {
        try {
            $this->assertSafeUrl($url);
        } catch (SsrfException) {
            return false;
        }

        return true;
    }

    public function assertSafeHost(string $host): void
    {
        $this->resolvePublicAddresses($host);
    }

    /**
     * @return list<string>
     */
    public function resolvePublicAddresses(string $host): array
    {
        $host = strtolower(trim($host, '[]'));

        if ($host === '' || $host === 'localhost') {
            throw new SsrfException('SSRF guard: localhost is not allowed.');
        }

        foreach (self::BLOCKED_HOST_SUFFIXES as $suffix) {
            if ($host === ltrim($suffix, '.') || str_ends_with($host, $suffix)) {
                throw new SsrfException("SSRF guard: host '{$host}' is not allowed.");
            }
        }

        $addresses = filter_var($host, FILTER_VALIDATE_IP) !== false ? [$host] : $this->resolve($host);

        if ($addresses === []) {
            throw new SsrfException("SSRF guard: host '{$host}' could not be resolved.");
        }

        foreach ($addresses as $address) {
            if (!self::isPublicIp($address)) {
                throw new SsrfException("SSRF guard: host '{$host}' resolves to a non-public address.");
            }
        }

        return array_values(array_unique($addresses));
    }

    public static function isPublicIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        $packed = @inet_pton($ip);

        if ($packed !== false && strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $mapped = @inet_ntop(substr($packed, 12));

            return $mapped !== false && self::isPublicIp($mapped);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        foreach (self::BLOCKED_RANGES as $range) {
            if (CidrMatcher::ipInRange($ip, $range)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<string>
     */
    private function resolve(string $host): array
    {
        if ($this->resolver instanceof Closure) {
            $resolved = ($this->resolver)($host);

            return array_values(array_filter(
                $resolved,
                static fn (string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP) !== false
            ));
        }

        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        $addresses = [];

        if (is_array($records)) {
            foreach ($records as $record) {
                $ip = $record['ip'] ?? $record['ipv6'] ?? null;

                if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                    $addresses[] = $ip;
                }
            }
        }

        if ($addresses === []) {
            $ipv4 = @gethostbynamel($host);

            if (is_array($ipv4)) {
                foreach ($ipv4 as $ip) {
                    if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                        $addresses[] = $ip;
                    }
                }
            }
        }

        return array_values(array_unique($addresses));
    }
}
