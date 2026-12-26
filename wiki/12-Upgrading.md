# Upgrading
**English** · [Русский](12-Upgrading.ru.md) · [Deutsch](12-Upgrading.de.md) · [Español](12-Upgrading.es.md) · [中文](12-Upgrading.zh.md) · [हिन्दी](12-Upgrading.hi.md)

## Upgrading from 2.2.1 to 3.0.0

3.0.0 is a breaking runtime release: **PHP 8.5.14+ is required** (`composer.json` requires `php >= 8.5.14`, CI runs PHP 8.5.14). PHP 8.1–8.5.13 installations must be upgraded first.

1. No mandatory schema change was introduced beyond 2.2.1; apply `../migrations/schema.sql` if you have not done so.
2. Review the new optional configuration blocks: `blocked_ranges`, `whitelisted_paths`, `crawler_verification`, `geoip`, `rule_feed` and `admin.reject_breached_passwords`. They are disabled/empty by default.
3. `whitelisted_paths` now only matches canonical origin-form paths; encoded, dot-segment, repeated-slash or malformed URIs continue through payload/header scanning. Re-check existing entries.
4. `CurlTransport` now resolves and pins public destination addresses, disables environment proxies, requires HTTPS and validates headers. Custom outbound transports that are not `CurlTransport` should enforce equivalent SSRF rules.
5. To use the signed rule feed, set `rule_feed.public_key`/`url`/`cache_file` and run `php tools/rules-feed.php` from cron; the request path only verifies the cache file.
6. To use GeoIP country blocking, provide a CSV of `CIDR,ISO3166` rows and enable `geoip`; unknown countries fail open.
7. `Support\WebAuthn` and `tools/malware-scan.php` are additive components and do not alter existing admin login behaviour.

## Upgrading from 2.2.0 to 2.2.1

2.2.1 is a backwards-compatible security release; all V-01…V-14 audit fixes are included.

1. Apply `../migrations/schema.sql` when `auto_migrate = false`: it adds
   `php_shield_admin_login_attempts` (server-side admin lockout) and `php_shield_totp_counters`
   (single-use TOTP steps). `php_shield_rate_counters` needs no DDL change; the limiter now writes
   one row per key/window bucket and old rows are ignored and pruned normally. The worker now needs
   explicit non-empty `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`.
2. Existing blocks recorded under an IPv4-mapped IPv6 spelling (`::ffff:1.2.3.4`) no longer match
   the new canonical key `1.2.3.4`. Review active rows with the SELECT in `../migrations/schema.sql`
   and merge/re-add them under the dotted IPv4 key; historical incidents may stay as recorded.
3. Check `trusted_ips`: invalid entries, bare `0.0.0.0`/`::` and `/0` ranges now raise
   `ConfigurationException`. `trusted_proxies` already enforced this in 2.2.
4. Callers of `inspect()` now get `findings => ['security_policy_violation']` by default instead
   of rule names. Set `'expose_findings' => true` only if a caller depends on the old names; the
   incident journal always has the detailed names.
5. If `PHP_SHIELD_CONFIG` points outside the project, set `PHP_SHIELD_CONFIG_DIR` to its allowed
   directory or move it inside the project. Invalid overrides are rejected (admin 500, worker 2).
6. `admin.totp_secret` is validated at construction (valid base32, ≥16 decoded bytes). Admin login
   failures are now also persisted server-side (surviving session loss), TOTP codes are single-use,
   and an unavailable login limiter/lockout denies login with 503. Configure monitoring for that
   deliberate fail-closed admin path; visitor requests remain fail-open.
7. Rate limiting is now a weighted two-bucket sliding window (MySQL bucket rows; Redis atomic Lua
   hash). Redis string keys from older versions are dropped on first use. No configuration change
   is required.

## Upgrading from 2.1 to 2.2

2.2 is backwards compatible; no API breaks are required.

1. Apply `../migrations/schema.sql`: the database limiter now uses `php_shield_rate_counters`
   (fixed-window atomic counter). The 2.1 table `php_shield_rate_limit` is no longer written and can
   be dropped after verifying the new table is in place. If `auto_migrate` is `true` the new table is
   created automatically.
2. `public/admin/index.php` now requires `DB_HOST`, `DB_USER`, `DB_PASS` and `DB_NAME` in the
   environment — the `root`/empty-password fallback is gone.
3. Optional: set `admin.allowed_ips`, `admin.totp_secret` and review `admin.login_limit` /
   `admin.login_window`; see `../config/production.php` for a preset.
4. Detection now scans parameter names, raw bodies/JSON (`scan_raw_body`), extra headers
   (`scan_headers`) and decodes payloads up to three times; run in `monitor` for a day if your traffic
   has unusual JSON or headers and tune `scan_headers` if needed.
5. `trusted_proxies` now rejects invalid CIDRs and catch-all ranges (`0.0.0.0/0`, `::/0`) with
   `ConfigurationException`; fix any such entries before deploying.

## Upgrading from SecurityMiddleware 1.x

2.0 is a deliberate break. The package name changed, the decision engine moved into its own class, and
the state class lost the ability to detect. Everything below is mechanical except the last item.

## What changed

| 1.x | 2.0 |
|---|---|
| package `deynekin/security-middleware` | package `paulmann/php-shield`, namespace `Deynekin\PhpShield\` |
| `SecurityMiddleware::isRequestAllowed()` decided | `Middleware\Shield::inspect()` decides; `isRequestAllowed()` remains as a boolean facade |
| one class detected and stored | `Shield` detects, `SecurityMiddleware` stores (ADR-005) |
| `ShieldFactory::create()` returned the middleware | returns `Shield`; `createWithComponents()` needs no MySQL |
| fixed block duration for a high score | severity-based lifetimes |
| `BlockStoreInterface::block($ip, $reason)` | `block($ip, $reason, $severity)`; `countIncidents()` and `getRecentIncidents()` are required |
| default `mode` was `block`, `trusted_ips` covered private ranges | default `monitor`, loopback only |
| — | AbuseIPDB.com / AbuseIPDB.ru reputation |

## Migrating the entry point

```php
// 1.x
$middleware = new SecurityMiddleware($config, $mysqli);
if (!$middleware->isRequestAllowed($_POST, $_SERVER)) {
    http_response_code(403);
    exit;
}
```

```php
// 2.0
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_POST + $_GET, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}
```

If you only need the boolean, `$shield->isRequestAllowed($request, $server)` still exists — but you lose
the reason, which is what you need when a user complains.

## Migrating state calls

```php
// 1.x
$middleware->blockIp($ip, 'scanner');
// 2.0
$shield->middleware()->blockIp($ip, 'scanner', SecurityMiddleware::SEVERITY_HIGH);
```

`recordIncident()`, `recordFailedAttempt()`, `activeBlocks()`, `stats()` and `cleanup()` moved to the
state object unchanged. The severity constants live on `Middleware\SecurityMiddleware`
(`SEVERITY_LOW`, `SEVERITY_MEDIUM`, `SEVERITY_HIGH`, `SEVERITY_CRITICAL`).

## Migrating a custom store

Implement the new signature and the two required incident methods:

```php
public function block(string $ip, string $reason, string $severity = 'medium'): void;
public function countIncidents(string $ip, int $seconds): int;
public function getRecentIncidents(int $limit): array;
```

Optional capabilities stay optional: `FailedAttemptStoreInterface` and `MaintenanceStoreInterface`.
A store that implements only `BlockStoreInterface` keeps working — counters and cleanup are simply not
available.

## Schema migration

`auto_migrate` adds the `severity` column and the two new tables. In production, apply
`../migrations/schema.sql` and keep `auto_migrate = false`. The drift between the runtime DDL and the
schema file (F-15) is fixed, so both paths produce the same table set.

## The one thing to change deliberately

The default mode is now `monitor`, and `trusted_ips` no longer exempts private ranges. A deployment
that relied on the old defaults will appear to "stop blocking":

1. run in `monitor` for a few days and read the journal;
2. set `trusted_ips` to the networks you actually trust — nothing wider;
3. switch to `block`.

That is the intended sequence: the 1.x defaults either blocked real users or exempted whole networks,
and both are defects rather than features.
