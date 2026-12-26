<?php
/**
 * Live smoke test for the AbuseIPDB integration.
 *
 * Usage:
 *   ABUSEIPDB_API_KEY=... php tools/live-abuseipdb.php [ip] [--provider=com|ru]
 *
 * Prints the parsed reputation, never the key. Exit code 0 = the provider
 * answered, 1 = no answer (network, auth, quota).
 */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\ThreatIntel\AbuseIpDbProvider;
use Deynekin\PhpShield\ThreatIntel\CurlTransport;
use Deynekin\PhpShield\ThreatIntel\IpReputation;

$ip = '8.8.8.8'; // NOSONAR: documentation default address for the live smoke test
$providerName = 'com';
$positional = [];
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
    if (str_starts_with($argument, '--provider=')) {
        $providerName = strtolower(trim(substr($argument, strlen('--provider='))));

        if ($providerName !== 'com' && $providerName !== 'ru') {
            fwrite(STDERR, "Unknown provider; use --provider=com or --provider=ru.\n");
            exit(2);
        }

        continue;
    }

    if (str_starts_with($argument, '-')) {
        fwrite(STDERR, "Unknown option: {$argument}\n");
        exit(2);
    }

    $positional[] = $argument;
}

if (count($positional) > 1) {
    fwrite(STDERR, "Only one IP address may be passed.\n");
    exit(2);
}

if ($positional !== []) {
    $ip = $positional[0];
}

$key = getenv($providerName === 'ru' ? 'ABUSEIPDB_RU_API_KEY' : 'ABUSEIPDB_API_KEY');

if (!is_string($key) || trim($key) === '') {
    fwrite(STDERR, "Set ABUSEIPDB_API_KEY (or ABUSEIPDB_RU_API_KEY) first.\n");
    exit(1);
}

$key = trim($key);

$provider = $providerName === 'ru'
    ? AbuseIpDbProvider::ru(new CurlTransport(), $key)
    : AbuseIpDbProvider::com(new CurlTransport(), $key);

try {
    $reputation = $provider->lookup($ip);
} catch (ThreatIntelException $exception) {
    fwrite(STDERR, 'provider error: ' . $exception->getMessage() . "\n");
    exit(1);
}

if (!$reputation instanceof IpReputation) {
    echo "no opinion for {$ip}\n";
    exit(1);
}

printf(
    "%s: ip=%s score=%d whitelisted=%s reports=%d distinct=%d country=%s isp=%s usage=%s last=%s\n",
    $reputation->provider,
    $reputation->ip,
    $reputation->abuseConfidenceScore,
    $reputation->isWhitelisted ? 'yes' : 'no',
    $reputation->totalReports,
    $reputation->distinctUsers,
    $reputation->countryCode,
    $reputation->isp,
    $reputation->usageType,
    $reputation->lastReportedAt
);

exit(0);
