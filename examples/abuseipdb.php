<?php
/**
 * Example: IP reputation through AbuseIPDB.com with AbuseIPDB.ru as fallback.
 *
 * Keys are read from the environment; never hard-code them.
 *
 *   export ABUSEIPDB_API_KEY=...
 *   export ABUSEIPDB_RU_API_KEY=...
 */

require_once __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;
use Deynekin\PhpShield\Support\Config;

$config = Config::fromFile(__DIR__ . '/../config/default.php');

$comKey = getenv('ABUSEIPDB_API_KEY');
$ruKey = getenv('ABUSEIPDB_RU_API_KEY');
$hasComKey = is_string($comKey) && trim($comKey) !== '';
$hasRuKey = is_string($ruKey) && trim($ruKey) !== '';

if (!$hasComKey && !$hasRuKey) {
    fwrite(STDERR, "Export ABUSEIPDB_API_KEY and/or ABUSEIPDB_RU_API_KEY first.\n");
    exit(1);
}

$ipReputation = $config['ip_reputation'] ?? [];

if (!is_array($ipReputation)) {
    throw new RuntimeException('Configuration key ip_reputation must be an array.');
}

$config['mode'] = 'block';
$ipReputation['enabled'] = true;
$ipReputation['mode'] = 'sync'; // this standalone example performs the lookup inline
$ipReputation['block_score'] = 75; // block from this abuseConfidenceScore
$ipReputation['flag_score'] = 25;  // only journal from here

// The two providers share the API v2 contract; the order is the fallback order.
$ipReputation['providers'] = [
    [
        'name' => 'abuseipdb.com',
        'base_url' => 'https://api.abuseipdb.com/api/v2',
        'api_key' => null,
        'api_key_env' => 'ABUSEIPDB_API_KEY',
    ],
    [
        'name' => 'abuseipdb.ru',
        'base_url' => 'https://abuseipdb.ru/api/v2',
        'api_key' => null,
        'api_key_env' => 'ABUSEIPDB_RU_API_KEY',
    ],
];
$config['ip_reputation'] = $ipReputation;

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
    $shield = ShieldFactory::create($config, $mysqli);
} catch (Throwable $exception) {
    error_log('PHP-Shield example: startup failed: ' . $exception->getMessage());
    http_response_code(500);
    exit("Startup failed.\n");
}

// A request from an address with a bad reputation is blocked in 'block' mode and
// journaled in 'monitor' mode — the same call either way.
$decision = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

if ($decision['blocked']) {
    http_response_code($decision['status']);
    exit("Blocked: {$decision['reason']} (score {$decision['score']})\n");
}

echo "Allowed (score {$decision['score']})\n";
