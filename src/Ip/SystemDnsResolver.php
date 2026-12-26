<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

final class SystemDnsResolver implements DnsResolverInterface
{
    #[\Override]
    public function reverse(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        if (!function_exists('gethostbyaddr')) {
            return null;
        }

        $host = @gethostbyaddr($ip);

        if (!is_string($host)) {
            return null;
        }

        $host = strtolower(rtrim($host, '.'));

        if ($host === '' || $host === $ip || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return null;
        }

        return $host;
    }

    /**
     * @return list<string>
     */
    #[\Override]
    public function forward(string $host): array
    {
        $host = rtrim(trim($host), '.');

        if ($host === '') {
            return [];
        }

        $addresses = [];

        if (function_exists('dns_get_record')) {
            $records = @dns_get_record($host, DNS_A | DNS_AAAA);

            if (is_array($records)) {
                foreach ($records as $record) {
                    /** @var mixed $ip */
                    $ip = $record['ip'] ?? $record['ipv6'] ?? null;

                    if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                        $addresses[] = $ip;
                    }
                }
            }
        }

        if ($addresses === [] && function_exists('gethostbynamel')) {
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
