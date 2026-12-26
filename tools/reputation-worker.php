<?php
/**
 * Reputation worker: fills the IP reputation cache out of band.
 *
 * The request path never calls AbuseIPDB — it only queues unknown addresses.
 * Run this worker from cron every minute:
 *
 *   * * * * * php /path/to/PHP-Shield/tools/reputation-worker.php
 *
 * Options:
 *   --status        print the queue size and exit
 *   --ip=1.2.3.4    look one address up now (debugging)
 *   --limit=N       override ip_reputation.per_run for this run
 */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\ShieldFactory;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\ConfigPath;

$projectRoot = dirname(__DIR__);

try {
    $configPath = ConfigPath::resolve(
        $projectRoot,
        $projectRoot . '/config/default.php',
        getenv('PHP_SHIELD_CONFIG'),
        getenv('PHP_SHIELD_CONFIG_DIR')
    );
} catch (ConfigurationException $exception) {
    fwrite(STDERR, 'Invalid PHP_SHIELD_CONFIG: ' . $exception->getMessage() . "\n");
    exit(2);
}

try {
    $config = Config::fromFile($configPath);
} catch (Throwable $exception) {
    fwrite(STDERR, 'Configuration file failed to load: ' . $exception->getMessage() . "\n");
    exit(2);
}

$singleIp = null;
$limitOverride = null;
$statusOnly = false;
$cliArguments = static function (mixed $raw): array {
    if (!is_array($raw)) {
        return [];
    }

    $arguments = [];

    foreach (array_keys($raw) as $index) {
        /** @var mixed $argument */
        $argument = $raw[$index] ?? null;

        if (is_string($argument)) {
            $arguments[] = $argument;
        }
    }

    return $arguments;
};
$arguments = $cliArguments($_SERVER['argv'] ?? []);

foreach (array_slice($arguments, 1) as $argument) {
    if ($argument === '--status') {
        $statusOnly = true;

        continue;
    }

    if (str_starts_with($argument, '--ip=')) {
        $singleIp = trim(substr($argument, strlen('--ip=')));

        if ($singleIp === '' || filter_var($singleIp, FILTER_VALIDATE_IP) === false) {
            fwrite(STDERR, "Invalid --ip value; expected an IP address.\n");
            exit(2);
        }

        continue;
    }

    if (str_starts_with($argument, '--limit=')) {
        $value = trim(substr($argument, strlen('--limit=')));

        if (preg_match('/^[1-9]\d*$/', $value) !== 1) {
            fwrite(STDERR, "Invalid --limit value; expected a positive integer.\n");
            exit(2);
        }

        $limitOverride = (int) $value;

        continue;
    }

    if (str_starts_with($argument, '-')) {
        fwrite(STDERR, "Unknown option: {$argument}\n");
        exit(2);
    }
}

$required = [
    'DB_HOST' => getenv('DB_HOST'),
    'DB_USER' => getenv('DB_USER'),
    'DB_PASS' => getenv('DB_PASS'),
    'DB_NAME' => getenv('DB_NAME'),
];
$missing = [];
$databaseValues = [];

foreach ($required as $name => $value) {
    if (!is_string($value) || $value === '') {
        $missing[] = $name;

        continue;
    }

    $databaseValues[$name] = $value;
}

if ($missing !== []) {
    fwrite(
        STDERR,
        'Missing required environment variables: ' . implode(', ', $missing)
        . ". DB_HOST, DB_USER, DB_PASS and DB_NAME are required; there is no root/empty-password fallback.\n"
    );
    exit(2);
}

if (!class_exists(mysqli::class)) {
    fwrite(STDERR, "The mysqli extension is required for the reputation worker.\n");
    exit(2);
}

$dbHost = $databaseValues['DB_HOST'] ?? '';
$dbUser = $databaseValues['DB_USER'] ?? '';
$dbPass = $databaseValues['DB_PASS'] ?? '';
$dbName = $databaseValues['DB_NAME'] ?? '';

try {
    $mysqli = new mysqli($dbHost, $dbUser, $dbPass, $dbName);
} catch (mysqli_sql_exception $exception) {
    fwrite(STDERR, 'Database connection failed (error code ' . $exception->getCode() . ").\n");
    exit(2);
}

$checker = ShieldFactory::createReputationChecker($config, $mysqli);

if ($checker === null) {
    fwrite(STDERR, "IP reputation is disabled or has no API key: nothing to do.\n");
    exit(0);
}

if ($statusOnly) {
    printf(
        "queue=%d providers=%s mode=%s\n",
        $checker->queueSize(),
        implode(',', $checker->providerNames()),
        $checker->isAsync() ? 'async' : 'sync'
    );
    exit(0);
}

if ($singleIp !== null) {
    try {
        $reputation = $checker->fetchOrThrow($singleIp);
    } catch (ThreatIntelException $exception) {
        fwrite(STDERR, 'lookup failed: ' . $exception->getMessage() . "\n");
        exit(3);
    }

    if ($reputation === null) {
        echo "no opinion for {$singleIp}\n";
        exit(0);
    }

    printf(
        "%s: ip=%s score=%d whitelisted=%s reports=%d\n",
        $reputation->provider,
        $reputation->ip,
        $reputation->abuseConfidenceScore,
        $reputation->isWhitelisted ? 'yes' : 'no',
        $reputation->totalReports
    );
    exit(0);
}

if (!$checker->isAsync()) {
    fwrite(STDERR, "ip_reputation.mode is 'sync': lookups happen inline, the queue is unused.\n");
    exit(0);
}

if (is_int($limitOverride)) {
    /** @var mixed $reputationConfig */
    $reputationConfig = $config['ip_reputation'] ?? null;

    if (is_array($reputationConfig)) {
        $reputationConfig['per_run'] = $limitOverride;
        $config['ip_reputation'] = $reputationConfig;
    }
}

$worker = ShieldFactory::createReputationWorker($config, $mysqli);

if ($worker === null) {
    fwrite(STDERR, "Worker is not available for the current configuration.\n");
    exit(0);
}

$lockHandle = @fopen(sys_get_temp_dir() . '/php-shield-reputation-worker.lock', 'c');

if ($lockHandle !== false && !flock($lockHandle, LOCK_EX | LOCK_NB)) {
    fwrite(STDERR, "Another reputation worker run is already in progress.\n");
    exit(0);
}

$stats = $worker->drain();

printf(
    "processed=%d fetched=%d empty=%d failed=%d skipped=%d queued=%d\n",
    $stats['processed'],
    $stats['fetched'],
    $stats['empty'],
    $stats['failed'],
    $stats['skipped'],
    $stats['queued']
);

exit(0);
