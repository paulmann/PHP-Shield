<?php
/**
 * Basic usage: create the shield, inspect a request, act on the decision.
 */

require_once __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\PathMatcher;

$config = Config::fromFile(__DIR__ . '/../config/default.php');
$config['mode'] = 'monitor'; // start safe; switch to 'block' after reviewing the incidents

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
    error_log('PHP-Shield example: database connection failed: ' . $exception->getMessage());
    http_response_code(500);
    exit('Database connection failed.');
}

/** @var array<string, mixed> $server */
$server = $_SERVER;
// Keep GET and POST separate so a POST field cannot shadow a GET payload.
/** @var array<string, mixed> $requestData */
$requestData = ['query' => $_GET, 'body' => $_POST];

$shield = ShieldFactory::create($config, $mysqli);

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
    header('Content-Type: application/json');
    $encoded = json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]);
    echo is_string($encoded) ? $encoded : '{"error":"blocked"}';
    exit;
}

echo "Request allowed (score {$decision['score']})\n";
