# Configuration reference
**English** · [Русский](02-Configuration.ru.md) · [Deutsch](02-Configuration.de.md) · [Español](02-Configuration.es.md) · [中文](02-Configuration.zh.md) · [हिन्दी](02-Configuration.hi.md)

`../config/default.php` is the annotated reference; every default below is quoted from it. Read
configuration through `Support\Config` — a wrong type, an unknown mode or an unknown rule name raises
`Deynekin\PhpShield\Exception\ConfigurationException` instead of silently disabling protection.

## Switches and modes

| Key | Default | Notes |
|---|---|---|
| `enabled` | `true` | master switch for the whole shield |
| `mode` | `monitor` | `monitor`, `challenge`, `block`; any other value throws |
| `enable_content_scanning` | `true` | scan GET/POST payloads |
| `enable_header_scanning` | `true` | scan request headers (User-Agent and `scan_headers`) |
| `scan_request_uri` | `true` | also scan `REQUEST_URI`: parameters that never reach the application still hit the server |
| `scan_raw_body` | `true` | scan the raw body; JSON is unpacked recursively, the caller may pass it as the fifth `inspect()` argument |
| `max_body_scan_bytes` | `65536` | hard limit for body scanning; a declared `Content-Length` above it skips the `php://input` read entirely |
| `scan_headers` | `HTTP_REFERER`, `HTTP_ORIGIN`, `HTTP_COOKIE`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_REAL_IP` | extra request headers checked with every enabled rule |
| `incident_throttle_seconds` | `600` | repeated monitor/flag findings from one address are journaled at most once per window |

## Thresholds and durations

| Key | Default | Notes |
|---|---|---|
| `block_threshold` | `50` | score that blocks in `block` mode |
| `challenge_threshold` | `30` | score refused in `challenge` mode |
| `suspicious_threshold` | `20` | journaled once per 10 minutes, never blocked |
| `expose_findings` | `false` | return matched rule names in the decision's `findings`; by default callers get the generic `security_policy_violation` and details stay in the incident journal |
| `block_duration` | `3600` | base lifetime in seconds, multiplied by the severity |
| `rate_limit_block_duration` | `300` | block applied when a rate limit breaks |
| `max_failed_attempts` | `25` | failed logins before an address is blocked once; `0` disables |

`severity_block_multipliers` maps severity to a lifetime multiplier: `low` 0.5, `medium` 1.0, `high`
4.0, `critical` 12.0. With the default `block_duration` that is 30 minutes, 1 hour, 4 hours and 12
hours. A permanent block is never automatic.

## Addresses

| Key | Default | Notes |
|---|---|---|
| `trusted_ips` | `127.0.0.1`, `::1` | every address here bypasses **all** checks and is never counted; invalid entries, bare `0.0.0.0`/`::` and catch-all `/0` ranges raise `ConfigurationException` at construction |
| `trusted_proxies` | empty | only these may set `X-Forwarded-For` / `X-Real-IP`; the chain is read right to left; invalid ranges and catch-all ranges (`0.0.0.0/0`, `::/0`) raise `ConfigurationException` |
| `blocked_ranges` | empty | exact IPs, CIDR, IPv4 wildcard/group ranges (`192.0.2.*`, `192.0.2.[1-100]`) and linear ranges (`192.0.2.1-192.0.2.100`), checked before the block store |
| `whitelisted_paths` | empty | canonical URL path patterns (`/health`, `/api/public/*`) that skip payload/header scanning; rate limits, blocks, GeoIP, crawler verification and reputation still apply; encoded/traversal/repeated-slash paths are never whitelisted |
| `crawler_verification.enabled` | `false` | FCrDNS-verify claimed crawlers (adds DNS lookups to the request path; results cached in the reputation cache) |
| `crawler_verification.cache_ttl` | `3600` | seconds a crawler verification result is cached |
| `geoip.enabled` | `false` | enable country blocking from a local GeoIP CSV (see [Additional protections](16-Additional-Protections.md)) |
| `geoip.database_path` | empty | CSV of `CIDR,ISO3166` rows (IPv4 and IPv6 CIDR) |
| `geoip.blocked_countries` | `[]` | ISO alpha-2 codes denied with `403 country_blocked` (journaled in `monitor`) |
| `geoip.allowed_countries` | `[]` | non-empty allow list restricts access to these countries |
| `rule_feed.enabled` | `false` | load signed extra rules from the cached Ed25519 envelope |
| `rule_feed.url` | empty | HTTPS feed URL used by `tools/rules-feed.php` |
| `rule_feed.public_key` | empty | base64 Ed25519 public key (32 bytes) |
| `rule_feed.cache_file` | empty | local cache file read and verified on the request path |
| `rule_feed.max_rules` | `200` | maximum rules accepted from one envelope |
| `rule_feed.timeout` | `2` | feed update timeout in seconds |

Keep both lists short. A `trusted_ips` entry that a client can reach through a spoofed forwarded
header is a full bypass — that defect existed in 1.x and is covered by `IpResolverTest` now.

## Rate limits

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Each entry is `['limit' => int, 'window' => seconds]` and is applied per address and endpoint. See
[Rate limiting](07-Rate-Limiting.md) for the backends.

## Detection rules

| Key | Default | Notes |
|---|---|---|
| `enabled_rules` | all fourteen | `sql_injection`, `xss`, `command_injection`, `path_traversal`, `file_inclusion`, `suspicious_header`, `xxe`, `ssti`, `nosql_injection`, `deserialization`, `webshell`, `header_injection`, `ssrf`, `probe_path`; an unknown name throws |
| `rules.<name>.enabled` | `true` | per-rule switch for tuning without editing the registry |

Rule scores and patterns: [Detection rules](03-Detection-Rules.md).

## IP reputation

| Key | Default | Notes |
|---|---|---|
| `ip_reputation.enabled` | `false` | reputation costs quota and network time; enable it deliberately |
| `ip_reputation.block_score` | `75` | `abuseConfidenceScore` that blocks |
| `ip_reputation.flag_score` | `25` | score that is only journaled |
| `ip_reputation.cache_ttl` | `86400` | seconds a cached answer is trusted |
| `ip_reputation.max_age_days` | `90` | `maxAgeInDays` sent to the API |
| `ip_reputation.timeout` | `2` | per-request timeout in seconds |
| `ip_reputation.circuit_breaker.failures` | `5` | consecutive errors before a provider is skipped |
| `ip_reputation.circuit_breaker.cooldown` | `120` | seconds the broken provider is skipped |
| `ip_reputation.max_queue` | `10000` | hard cap on the waiting queue; `0` = unlimited |
| `ip_reputation.providers[]` | `.com`, then `.ru` | tried in order; keys come from `api_key_env` |

Full behaviour, quota handling and the fallback ladder: [IP reputation](04-IP-Reputation.md).

## Storage and rate limiter

| Key | Default | Notes |
|---|---|---|
| `auto_migrate` | `true` | create tables on first use; set `false` in production and apply `../migrations/schema.sql` (`../config/production.php` does this) |
| `rate_limiter` | `database` | `database` or `redis`; any other value throws |
| `redis.host`, `redis.port` | `127.0.0.1`, `6379` | connection for `RedisRateLimiter` |
| `redis.password` | `null` | masked in the dashboard dump |
| `redis.database` | `0` | Redis database index |
| `redis.prefix` | `phpshield:rl:` | key prefix |

## Admin

| Key | Default | Notes |
|---|---|---|
| `admin.enabled` | `true` | dashboard availability |
| `admin.username` | `admin` | login name |
| `admin.password_hash` | empty | `password_hash()` output; empty **disables login entirely** |
| `admin.session_name` | `php_shield_admin` | session cookie name |
| `admin.session_timeout` | `3600` | idle timeout in seconds |
| `admin.cookie_samesite` | `Strict` | `Strict`, `Lax` or `None` |
| `admin.cookie_secure` | `null` | `null` decides from `$_SERVER['HTTPS']` |
| `admin.login_limit` | `5` | login attempts per IP per window through the rate limiter; the admin path is fail-closed on limiter errors |
| `admin.login_window` | `300` | login throttle window in seconds |
| `admin.totp_secret` | empty | optional base32 TOTP secret (RFC 6238, 30 s, 6 digits) that must decode to at least 16 bytes; accepted time-steps are single-use |
| `admin.allowed_ips` | empty | dashboard IP allowlist; empty is disabled and shows a warning in the panel |
| `admin.reject_breached_passwords` | `false` | optional Have I Been Pwned k-anonymity check on admin login; needs `ext-curl` and fails open on provider or cache errors |

The dashboard also needs `DB_HOST`, `DB_USER`, `DB_PASS` and `DB_NAME` in the environment; there is
no fallback to `root` or an empty password.

Failed admin logins are counted server-side in `php_shield_admin_login_attempts` (key
`admin_login:<client IP>`, five failures → five-minute lockout); the session lockout is kept as
defense in depth. A limiter or lockout-store error makes `authenticate()` refuse the login and log
the outage rather than silently fail open.

The dashboard and `tools/reputation-worker.php` accept `PHP_SHIELD_CONFIG` only if its
`realpath()` is inside the project root or inside an operator-approved directory named by
`PHP_SHIELD_CONFIG_DIR`. An invalid override is logged and rejected (admin: HTTP 500; worker:
exit 2). See also [Reverse proxies](09-Reverse-Proxies.md) for the forwarding-header rules.

## A production-shaped configuration

`../config/production.php` is a preset with `mode = block`, `auto_migrate = false`,
`admin.cookie_secure = true`, and environment-driven `trusted_proxies`, admin hash, TOTP secret and
allowlist:

```php
$config = require 'config/production.php';
```

Equivalently, by hand:

```php
$config = require 'config/default.php';

$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['rate_limiter'] = 'redis';
$config['trusted_ips'] = ['10.20.0.0/24'];          // your own network, nothing else
$config['trusted_proxies'] = ['10.0.0.5'];          // exactly the proxies in front of PHP
$config['ip_reputation'] = array_merge($config['ip_reputation'], [
    'enabled' => true,
]);
$config['admin']['password_hash'] = getenv('PHP_SHIELD_ADMIN_HASH');
$config['admin']['totp_secret'] = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');
$config['admin']['allowed_ips'] = ['10.20.0.0/24'];
```

Keys never live in the file: `api_key_env` names an environment variable, and the password hash comes
from the environment or a file outside the document root.
