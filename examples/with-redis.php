<?php
/**
 * Example using the Redis rate limiter (recommended for concurrent traffic).
 */

require_once __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\Ip\IpResolver;
use Deynekin\PhpShield\Middleware\SecurityMiddleware;
use Deynekin\PhpShield\Middleware\Shield;
use Deynekin\PhpShield\RateLimiting\RedisRateLimiter;
use Deynekin\PhpShield\Storage\MysqlBlockStore;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\PathMatcher;

$config = Config::fromFile(__DIR__ . '/../config/default.php');
$cfg = Config::fromArray($config);

if (!class_exists(Redis::class)) {
    fwrite(STDERR, "The redis extension is required for this example.\n");
    exit(1);
}

$env = static function (string $name, string $default): string {
    $value = getenv($name);

    return is_string($value) && $value !== '' ? $value : $default;
};

try {
    $mysqli = new mysqli(
        $env('DB_HOST', '127.0.0.1'),
        $env('DB_USER', 'root'),
        $env('DB_PASS', ''),
        $env('DB_NAME', 'php_shield')
    );
} catch (Throwable $exception) {
    fwrite(STDERR, 'Database connection failed: ' . $exception->getMessage() . "\n");
    exit(1);
}

try {
    $redis = new Redis();
    $connected = $redis->connect(
        $cfg->nestedString('redis.host', '127.0.0.1'),
        $cfg->nestedInt('redis.port', 6379),
        2.0
    );

    if (!$connected) {
        throw new RuntimeException('Redis connection failed.');
    }

    /** @var mixed $redisPassword */
    $redisPassword = $cfg->raw('redis.password');

    if (is_string($redisPassword) && $redisPassword !== '' && !$redis->auth($redisPassword)) {
        throw new RuntimeException('Redis authentication failed.');
    }

    $redisDatabase = $cfg->nestedInt('redis.database', 0);

    if ($redisDatabase > 0 && !$redis->select($redisDatabase)) {
        throw new RuntimeException('Redis database selection failed.');
    }
} catch (Throwable $exception) {
    fwrite(STDERR, 'Redis error: ' . $exception->getMessage() . "\n");
    exit(1);
}

$shield = new Shield(
    new SecurityMiddleware(new MysqlBlockStore($mysqli), $config),
    new RedisRateLimiter($redis, $cfg->nestedString('redis.prefix', 'phpshield:rl:')),
    new IpResolver($cfg->stringList('trusted_proxies')),
    $config
);

/** @var array<string, mixed> $server */
$server = $_SERVER;
/** @var array<string, mixed> $requestData */
$requestData = ['query' => $_GET, 'body' => $_POST];

$requestUri = isset($server['REQUEST_URI']) && is_string($server['REQUEST_URI'])
    ? $server['REQUEST_URI']
    : '/';
$endpoint = PathMatcher::extractPath($requestUri);
$decision = $shield->inspect(
    $requestData,
    $server,
    $endpoint !== '' ? $endpoint : '/'
);

if ($decision['blocked']) {
    http_response_code($decision['status']);

    if ($decision['status'] === 429) {
        header('Retry-After: ' . max(1, $cfg->nestedInt('rate_limit_block_duration', 300)));
    }

    exit("Blocked: {$decision['reason']}\n");
}

echo "Request allowed (Redis rate limiter)\n";
