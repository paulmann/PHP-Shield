<?php
/**
 * Signed external rule feed updater. Verifies the Ed25519 signature and
 * atomically writes the cached envelope for the request path to read.
 *
 * Usage: php tools/rules-feed.php
 */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\Detection\RuleFeed;
use Deynekin\PhpShield\Exception\ConfigurationException;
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

$config = require $configPath;

if (!is_array($config)) {
    $config = [];
}

try {
    $feed = RuleFeed::create($config);

    if (!$feed instanceof RuleFeed) {
        fwrite(STDERR, "rule_feed.enabled is false\n");
        exit(2);
    }

    $count = $feed->update();
    fwrite(STDOUT, "rules_updated={$count}\n");
    exit(0);
} catch (Throwable $exception) {
    fwrite(STDERR, 'Rule feed update failed: ' . $exception->getMessage() . "\n");
    exit(1);
}
