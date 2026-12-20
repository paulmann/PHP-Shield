<?php

declare(strict_types=1);

/**
 * Production preset: starts from config/default.php and applies the strict
 * defaults from the production checklist.
 *
 * Environment variables read here:
 *   PHP_SHIELD_TRUSTED_PROXIES   comma-separated CIDRs of your reverse proxies
 *   PHP_SHIELD_ADMIN_HASH        password_hash() output for admin.password_hash
 *   PHP_SHIELD_ADMIN_TOTP_SECRET base32 TOTP secret (optional)
 *   PHP_SHIELD_ADMIN_ALLOWED_IPS comma-separated CIDRs for the dashboard
 *
 * DB_HOST, DB_USER, DB_PASS and DB_NAME are required by public/admin/index.php
 * and tools/reputation-worker.php; they are never taken from this file.
 */

$config = require __DIR__ . '/default.php';

$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['admin']['cookie_secure'] = true;

$splitList = static function (string $name): array {
    $value = getenv($name);

    if (!is_string($value) || trim($value) === '') {
        return [];
    }

    $parts = preg_split('/[\s,]+/', trim($value)) ?: [];

    return array_values(array_filter($parts, static fn (string $item): bool => $item !== ''));
};

$trustedProxies = $splitList('PHP_SHIELD_TRUSTED_PROXIES');

if ($trustedProxies !== []) {
    $config['trusted_proxies'] = $trustedProxies;
}

$adminHash = getenv('PHP_SHIELD_ADMIN_HASH');

if (is_string($adminHash) && $adminHash !== '') {
    $config['admin']['password_hash'] = $adminHash;
}

$totpSecret = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');

if (is_string($totpSecret) && trim($totpSecret) !== '') {
    $config['admin']['totp_secret'] = trim($totpSecret);
}

$allowedIps = $splitList('PHP_SHIELD_ADMIN_ALLOWED_IPS');

if ($allowedIps !== []) {
    $config['admin']['allowed_ips'] = $allowedIps;
}

return $config;
