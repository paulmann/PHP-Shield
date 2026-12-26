<?php
/**
 * Example: send security headers, then run the shield.
 */

require_once __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\Middleware\Shield;
use Deynekin\PhpShield\ShieldFactory;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\PathMatcher;
use Deynekin\PhpShield\Support\SecurityHeaders;

$headers = [
    'Content-Security-Policy' => "default-src 'self'; script-src 'self'",
];

$isHttps = static function (mixed $value): bool {
    return is_string($value) && $value !== '' && strtolower($value) !== 'off';
};

if ($isHttps($_SERVER['HTTPS'] ?? '')) {
    $headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
}

SecurityHeaders::send($headers);

$env = static function (string $name, string $default): string {
    $value = getenv($name);

    return is_string($value) && $value !== '' ? $value : $default;
};

try {
    $config = Config::fromFile(__DIR__ . '/../config/default.php');
    $mysqli = new mysqli(
        $env('DB_HOST', '127.0.0.1'),
        $env('DB_USER', 'root'),
        $env('DB_PASS', ''),
        $env('DB_NAME', 'php_shield')
    );
    $shield = ShieldFactory::create($config, $mysqli);
} catch (Throwable $exception) {
    error_log('PHP-Shield example: startup failed: ' . $exception->getMessage());
    http_response_code(500);
    exit("Startup failed.\n");
}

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
    exit("Blocked: {$decision['reason']}\n");
}

echo 'Headers sent, request allowed by ' . Shield::class . " (score {$decision['score']})\n";
