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

        $host = @gethostbyaddr($ip);

        if (!is_string($host) || $host === '' || $host === $ip) {
            return null;
        }

        return strtolower(rtrim($host, '.'));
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
