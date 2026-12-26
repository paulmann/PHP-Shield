<?php

declare(strict_types=1);

/**
 * Production preset: starts from config/default.php and applies the strict
 * defaults from the production checklist.
 *
 * Environment variables read here:
 *   PHP_SHIELD_TRUSTED_PROXIES   comma-separated CIDRs of your reverse proxies
 *   PHP_SHIELD_TRUSTED_IPS       comma-separated addresses that bypass all checks
 *   PHP_SHIELD_ADMIN_HASH        password_hash() output for admin.password_hash
 *   PHP_SHIELD_ADMIN_TOTP_SECRET base32 TOTP secret (optional)
 *   PHP_SHIELD_ADMIN_ALLOWED_IPS comma-separated CIDRs for the dashboard
 *
 * DB_HOST, DB_USER, DB_PASS and DB_NAME are required by public/admin/index.php
 * and tools/reputation-worker.php; they are never taken from this file.
 */

use Deynekin\PhpShield\Support\Config;

$config = Config::fromFile(__DIR__ . '/default.php');
$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['trusted_ips'] = [];

/** @var mixed $adminConfig */
$adminConfig = $config['admin'] ?? [];

if (!is_array($adminConfig)) {
    throw new RuntimeException('Configuration key admin must be an array.');
}

$adminConfig['cookie_secure'] = true;

$splitList = static function (string $name): array {
    $value = getenv($name);

    if (!is_string($value) || trim($value) === '') {
        return [];
    }

    $parts = preg_split('/[\s,]+/', trim($value)) ?: [];

    return array_values(array_filter($parts, static fn (string $item): bool => $item !== ''));
};

$trustedIps = $splitList('PHP_SHIELD_TRUSTED_IPS');

if ($trustedIps !== []) {
    $config['trusted_ips'] = $trustedIps;
}

$trustedProxies = $splitList('PHP_SHIELD_TRUSTED_PROXIES');

if ($trustedProxies !== []) {
    $config['trusted_proxies'] = $trustedProxies;
}

$adminHash = getenv('PHP_SHIELD_ADMIN_HASH');

if (is_string($adminHash) && trim($adminHash) !== '') {
    $adminConfig['password_hash'] = trim($adminHash);
}

$totpSecret = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');

if (is_string($totpSecret) && trim($totpSecret) !== '') {
    $adminConfig['totp_secret'] = trim($totpSecret);
}

$allowedIps = $splitList('PHP_SHIELD_ADMIN_ALLOWED_IPS');

if ($allowedIps !== []) {
    $adminConfig['allowed_ips'] = $allowedIps;
}

$config['admin'] = $adminConfig;

return $config;
