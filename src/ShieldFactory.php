<?php

declare(strict_types=1);

namespace Deynekin\PhpShield;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\GeoIp\CountryResolverInterface;
use Deynekin\PhpShield\Ip\CrawlerVerifier;
use Deynekin\PhpShield\Ip\IpResolver;
use Deynekin\PhpShield\Ip\SystemDnsResolver;
use Deynekin\PhpShield\Middleware\SecurityMiddleware;
use Deynekin\PhpShield\Middleware\Shield;
use Deynekin\PhpShield\RateLimiting\DatabaseRateLimiter;
use Deynekin\PhpShield\RateLimiting\RateLimiterInterface;
use Deynekin\PhpShield\RateLimiting\RedisRateLimiter;
use Deynekin\PhpShield\Storage\BlockStoreInterface;
use Deynekin\PhpShield\Storage\MysqlBlockStore;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\ThreatIntel\AbuseIpDbProvider;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationCache;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationQueue;
use Deynekin\PhpShield\ThreatIntel\CurlTransport;
use Deynekin\PhpShield\ThreatIntel\HttpTransportInterface;
use Deynekin\PhpShield\ThreatIntel\MysqlReputationCache;
use Deynekin\PhpShield\ThreatIntel\MysqlReputationQueue;
use Deynekin\PhpShield\ThreatIntel\ReputationChecker;
use Deynekin\PhpShield\ThreatIntel\ReputationProviderInterface;
use Deynekin\PhpShield\ThreatIntel\ReputationQueueInterface;
use Deynekin\PhpShield\ThreatIntel\ReputationWorker;
use Redis;

/**
 * Convenience factory: builds a ready-to-use Shield from configuration.
 */
class ShieldFactory
{
    /**
     * Build the shield with the bundled MySQL storage and the configured
     * rate limiter driver.
     *
     * @param array<string, mixed> $config
     */
    public static function create(array $config, \mysqli $mysqli, ?Redis $redis = null): Shield
    {
        $cfg = Config::fromArray($config);
        $autoMigrate = $cfg->bool('auto_migrate', true);

        $rateLimiter = match ($cfg->string('rate_limiter', 'database')) {
            'database' => new DatabaseRateLimiter($mysqli, $autoMigrate),
            'redis' => new RedisRateLimiter($redis ?? self::connectRedis($cfg), self::redisPrefix($cfg)),
            default => throw new ConfigurationException(
                "Configuration key 'rate_limiter' must be 'database' or 'redis'."
            ),
        };

        return new Shield(
            new SecurityMiddleware(new MysqlBlockStore($mysqli, $autoMigrate), $config),
            $rateLimiter,
            new IpResolver($cfg->stringList('trusted_proxies')),
            $config,
            self::createReputationChecker($config, $mysqli),
            self::createCrawlerVerifier($cfg, $mysqli)
        );
    }

    /**
     * Build the shield from components you provide yourself.
     *
     * No MySQL and no Redis are required, which makes custom stores, SQLite
     * deployments and tests straightforward.
     *
     * @param array<string, mixed> $config
     */
    public static function createWithComponents(
        BlockStoreInterface $blockStore,
        RateLimiterInterface $rateLimiter,
        array $config = [],
        ?IpResolver $ipResolver = null,
        ?ReputationChecker $reputation = null,
        ?CrawlerVerifier $crawlerVerifier = null,
        ?CountryResolverInterface $countryResolver = null
    ): Shield {
        return new Shield(
            new SecurityMiddleware($blockStore, $config),
            $rateLimiter,
            $ipResolver ?? new IpResolver(Config::fromArray($config)->stringList('trusted_proxies')),
            $config,
            $reputation,
            $crawlerVerifier,
            $countryResolver
        );
    }

    /**
     * Build the AbuseIPDB layer from configuration.
     *
     * Providers are tried in the configured order: the list typically holds
     * abuseipdb.com first and abuseipdb.ru second, so one outage does not blind
     * the shield. A provider without an API key is skipped silently.
     *
     * `ip_reputation.mode` selects the behaviour: `async` (default) answers
     * from the cache only and queues unknown addresses for the worker; `sync`
     * performs the call inline.
     *
     * @param array<string, mixed> $config
     */
    public static function createReputationChecker(
        array $config,
        ?\mysqli $mysqli = null,
        ?HttpTransportInterface $transport = null
    ): ?ReputationChecker {
        $cfg = Config::fromArray($config);

        if (!$cfg->nestedBool('ip_reputation.enabled', false)) {
            return null;
        }

        $providers = self::buildProviders($cfg, $transport ?? new CurlTransport());

        if ($providers === []) {
            return null;
        }

        $autoMigrate = $cfg->bool('auto_migrate', true);

        $cache = $mysqli instanceof \mysqli
            ? new MysqlReputationCache($mysqli, $autoMigrate)
            : new ArrayReputationCache();

        $async = self::isAsync($cfg);

        return new ReputationChecker(
            $providers,
            $cache,
            $cfg->nestedInt('ip_reputation.cache_ttl', 86400),
            $cfg->nestedInt('ip_reputation.circuit_breaker.failures', 5),
            $cfg->nestedInt('ip_reputation.circuit_breaker.cooldown', 120),
            $async ? self::reputationQueue($cfg, $mysqli) : null,
            $async
        );
    }

    /**
     * Build the worker that drains the reputation queue.
     *
     * Returns null when reputation is disabled or configured for sync mode —
     * in that case there is nothing to drain.
     *
     * @param array<string, mixed> $config
     */
    public static function createReputationWorker(
        array $config,
        \mysqli $mysqli,
        ?HttpTransportInterface $transport = null
    ): ?ReputationWorker {
        $cfg = Config::fromArray($config);

        if (!$cfg->nestedBool('ip_reputation.enabled', false) || !self::isAsync($cfg)) {
            return null;
        }

        $providers = self::buildProviders($cfg, $transport ?? new CurlTransport());

        if ($providers === []) {
            return null;
        }

        $autoMigrate = $cfg->bool('auto_migrate', true);

        $maxQueue = max(0, $cfg->nestedInt('ip_reputation.max_queue', 10000));
        $queue = new MysqlReputationQueue($mysqli, $autoMigrate, $maxQueue);

        $checker = new ReputationChecker(
            $providers,
            new MysqlReputationCache($mysqli, $autoMigrate),
            $cfg->nestedInt('ip_reputation.cache_ttl', 86400),
            $cfg->nestedInt('ip_reputation.circuit_breaker.failures', 5),
            $cfg->nestedInt('ip_reputation.circuit_breaker.cooldown', 120),
            $queue,
            true
        );

        return new ReputationWorker(
            $queue,
            $checker,
            $cfg->nestedInt('ip_reputation.queue_batch', 50),
            $cfg->nestedInt('ip_reputation.per_run', 100),
            $cfg->nestedInt('ip_reputation.retry_after', 300)
        );
    }

    private static function createCrawlerVerifier(Config $cfg, ?\mysqli $mysqli): ?CrawlerVerifier
    {
        if (!$cfg->nestedBool('crawler_verification.enabled', false)) {
            return null;
        }

        $cache = $mysqli instanceof \mysqli
            ? new MysqlReputationCache($mysqli, $cfg->bool('auto_migrate', true))
            : new ArrayReputationCache();

        return new CrawlerVerifier(
            new SystemDnsResolver(),
            $cache,
            max(1, $cfg->nestedInt('crawler_verification.cache_ttl', 3600))
        );
    }

    private static function isAsync(Config $cfg): bool
    {
        $mode = strtolower(trim($cfg->nestedString('ip_reputation.mode', 'async')));

        if ($mode !== 'async' && $mode !== 'sync') {
            throw new ConfigurationException(
                "Configuration key 'ip_reputation.mode' must be 'async' or 'sync'; got '{$mode}'."
            );
        }

        return $mode === 'async';
    }

    private static function reputationQueue(Config $cfg, ?\mysqli $mysqli): ReputationQueueInterface
    {
        $maxQueue = max(0, $cfg->nestedInt('ip_reputation.max_queue', 10000));

        return $mysqli instanceof \mysqli
            ? new MysqlReputationQueue($mysqli, $cfg->bool('auto_migrate', true), $maxQueue)
            : new ArrayReputationQueue($maxQueue);
    }

    /**
     * @return list<ReputationProviderInterface>
     */
    private static function buildProviders(Config $cfg, HttpTransportInterface $transport): array
    {
        $configured = $cfg->raw('ip_reputation.providers');

        if (!is_array($configured)) {
            return [];
        }

        $maxAgeDays = $cfg->nestedInt('ip_reputation.max_age_days', 90);
        $timeout = $cfg->nestedFloat('ip_reputation.timeout', 2.0);

        $providers = [];

        foreach ($configured as $entry) {
            if (!is_array($entry)) {
                continue;
            }

            /** @var mixed $rawBaseUrl */
            $rawBaseUrl = $entry['base_url'] ?? null;
            $baseUrl = is_string($rawBaseUrl) && trim($rawBaseUrl) !== ''
                ? trim($rawBaseUrl)
                : AbuseIpDbProvider::COM_BASE_URL;
            /** @var mixed $rawName */
            $rawName = $entry['name'] ?? null;
            $name = is_string($rawName) && trim($rawName) !== '' ? trim($rawName) : null;

            if ($name === null) {
                $host = parse_url($baseUrl, PHP_URL_HOST);
                $name = is_string($host) && $host !== '' ? $host : 'abuseipdb.com';
            }

            /** @var mixed $apiKey */
            $apiKey = $entry['api_key'] ?? '';
            /** @var mixed $envName */
            $envName = $entry['api_key_env'] ?? '';
            $key = is_string($apiKey) ? $apiKey : '';

            if ($key === '' && is_string($envName) && $envName !== '') {
                $fromEnvironment = getenv($envName);
                $key = is_string($fromEnvironment) ? $fromEnvironment : '';
            }

            if ($key === '') {
                continue;
            }

            $providers[] = new AbuseIpDbProvider(
                $transport,
                $key,
                $baseUrl,
                $name,
                $maxAgeDays,
                max(0.5, $timeout)
            );
        }

        return $providers;
    }

    private static function redisPrefix(Config $cfg): string
    {
        $prefix = $cfg->nestedString('redis.prefix', 'phpshield:rl:');

        return $prefix !== '' ? $prefix : 'phpshield:rl:';
    }

    private static function connectRedis(Config $cfg): Redis
    {
        if (!class_exists(Redis::class)) {
            throw new ConfigurationException(
                'The redis extension is required when rate_limiter is set to "redis".'
            );
        }

        $host = $cfg->nestedString('redis.host', '127.0.0.1');
        $port = $cfg->nestedInt('redis.port', 6379);
        $password = $cfg->raw('redis.password');
        $database = $cfg->nestedInt('redis.database', 0);

        if ($port < 1 || $port > 65535) {
            throw new ConfigurationException("Configuration key 'redis.port' must be a valid TCP port.");
        }

        if ($password !== null && !is_string($password)) {
            throw new ConfigurationException("Configuration key 'redis.password' must be a string or null.");
        }

        if ($database < 0) {
            throw new ConfigurationException("Configuration key 'redis.database' must not be negative.");
        }

        try {
            $client = new Redis();

            if (!$client->connect($host, $port, 2.0)) {
                throw new ConfigurationException('Could not connect to Redis at the configured host and port.');
            }

            if (is_string($password) && $password !== '' && !$client->auth($password)) {
                throw new ConfigurationException('Redis authentication failed.');
            }

            if ($database > 0 && !$client->select($database)) {
                throw new ConfigurationException('Could not select the configured Redis database.');
            }
        } catch (ConfigurationException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new ConfigurationException('Redis connection failed: ' . $exception->getMessage());
        }

        return $client;
    }
}
