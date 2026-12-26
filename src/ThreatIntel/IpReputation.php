<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

/**
 * Normalised IP reputation reading.
 *
 * The field names follow the AbuseIPDB v2 `check` payload so the same object
 * can be produced by abuseipdb.com and by abuseipdb.ru, which implements the
 * same contract.
 */
final class IpReputation
{
    public function __construct(
        public readonly string $ip,
        public readonly string $provider,
        public readonly int $abuseConfidenceScore,
        public readonly bool $isWhitelisted,
        public readonly int $totalReports,
        public readonly int $distinctUsers,
        public readonly string $countryCode,
        public readonly string $isp,
        public readonly string $usageType,
        public readonly string $lastReportedAt,
        public readonly int $fetchedAt
    ) {
    }

    /**
     * @param array<array-key, mixed> $data the `data` object of the API response
     */
    public static function fromApiData(array $data, string $provider, int $fetchedAt): self
    {
        return new self(
            ip: self::stringValue($data, 'ipAddress'),
            provider: $provider,
            abuseConfidenceScore: max(0, min(100, self::intValue($data, 'abuseConfidenceScore'))),
            isWhitelisted: self::boolValue($data, 'isWhitelisted'),
            totalReports: self::intValue($data, 'totalReports'),
            distinctUsers: self::intValue($data, 'numDistinctUsers'),
            countryCode: self::stringValue($data, 'countryCode'),
            isp: self::stringValue($data, 'isp'),
            usageType: self::stringValue($data, 'usageType'),
            lastReportedAt: self::stringValue($data, 'lastReportedAt'),
            fetchedAt: $fetchedAt
        );
    }

    /**
     * Rebuild from a cached array (see toArray()).
     *
     * @param array<array-key, mixed> $row
     */
    public static function fromArray(array $row): ?self
    {
        $ip = $row['ip'] ?? null;
        $provider = $row['provider'] ?? null;
        $fetchedAt = $row['fetched_at'] ?? null;

        if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false
            || !is_string($provider) || !is_int($fetchedAt)
        ) {
            return null;
        }

        return new self(
            ip: $ip,
            provider: $provider,
            abuseConfidenceScore: max(0, min(100, self::parseInt($row['score'] ?? null))),
            isWhitelisted: self::parseBool($row['is_whitelisted'] ?? null),
            totalReports: max(0, self::parseInt($row['total_reports'] ?? null)),
            distinctUsers: max(0, self::parseInt($row['distinct_users'] ?? null)),
            countryCode: self::stringFromMixed($row['country_code'] ?? null),
            isp: self::stringFromMixed($row['isp'] ?? null),
            usageType: self::stringFromMixed($row['usage_type'] ?? null),
            lastReportedAt: self::stringFromMixed($row['last_reported_at'] ?? null),
            fetchedAt: $fetchedAt
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'ip' => $this->ip,
            'provider' => $this->provider,
            'score' => $this->abuseConfidenceScore,
            'is_whitelisted' => $this->isWhitelisted,
            'total_reports' => $this->totalReports,
            'distinct_users' => $this->distinctUsers,
            'country_code' => $this->countryCode,
            'isp' => $this->isp,
            'usage_type' => $this->usageType,
            'last_reported_at' => $this->lastReportedAt,
            'fetched_at' => $this->fetchedAt,
        ];
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function stringValue(array $data, string $key): string
    {
        return self::stringFromMixed($data[$key] ?? null);
    }

    private static function stringFromMixed(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function intValue(array $data, string $key): int
    {
        return self::parseInt($data[$key] ?? null);
    }

    private static function parseInt(mixed $value): int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_float($value) && floor($value) === $value && is_finite($value)) {
            return (int) $value;
        }

        if (is_string($value) && preg_match('/^\d+$/', $value) === 1) {
            return (int) $value;
        }

        return 0;
    }

    private static function parseBool(mixed $value): bool
    {
        return $value === true || $value === 1 || $value === '1' || $value === 'true';
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function boolValue(array $data, string $key): bool
    {
        return self::parseBool($data[$key] ?? null);
    }
}
