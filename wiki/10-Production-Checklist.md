# Production checklist
**English** · [Русский](10-Production-Checklist.ru.md) · [Deutsch](10-Production-Checklist.de.md) · [Español](10-Production-Checklist.es.md) · [中文](10-Production-Checklist.zh.md) · [हिन्दी](10-Production-Checklist.hi.md)

A deploy checklist, in the order that avoids surprises. Each item is something that has gone wrong in
a real deployment of this pattern.

## 1. Observe before you enforce

- [ ] `mode = monitor`
- [ ] `auto_migrate = true` for the first run (or apply `../migrations/schema.sql` yourself; `../config/production.php` sets it to `false`)
- [ ] the dashboard shows live statistics
- [ ] `php_shield_incidents` is filling with type, severity, endpoint and field

## 2. Tune against your own traffic

- [ ] read a week of incidents; disable rules that only fire on your own content editors
- [ ] set `trusted_ips` to your own networks and monitoring, nothing wider
- [ ] set `trusted_proxies` to exactly the proxies in front of PHP
- [ ] verify the client address with a forged `X-Forwarded-For` (see
      [Reverse proxies](09-Reverse-Proxies.md))

## 3. Harden the storage

- [ ] `auto_migrate = false` — no DDL on the request path (`config/production.php` sets this)
- [ ] `migrations/schema.sql` applied (including `php_shield_admin_login_attempts`, `php_shield_totp_counters` and `php_shield_rate_counters`), schema drift checked (`tools/db-selftest.php`)
- [ ] if upgrading from 2.2.0: reviewed the V-11 IPv4-mapped IPv6 note in `migrations/schema.sql`
- [ ] the database user of the shield has no `DROP`, `GRANT` or `FILE` privilege
- [ ] `DatabaseRateLimiter::prune()` and `cleanup()` are scheduled
- [ ] `tools/reputation-worker.php` runs from cron every minute when `ip_reputation.enabled` is true
  (async mode); `--status` shows the queue size. Set non-empty `DB_HOST`, `DB_USER`, `DB_PASS` and
  `DB_NAME` explicitly — the worker has no localhost/root/empty-password fallback
- [ ] The reputation queue is drained: `SELECT COUNT(*) FROM php_shield_reputation_queue` stays small;
  `ip_reputation.max_queue` caps it if the worker stops

## 4. Concurrency

- [ ] `rate_limiter = redis` if more than one PHP worker can accept requests
- [ ] Redis is not reachable from the internet
- [ ] a Redis outage was tested: requests must still pass (fail open) and be logged

## 5. Reputation

- [ ] `ip_reputation.enabled = true` with `block_score` high (for example 90) for the first days
- [ ] keys live in the environment (`ABUSEIPDB_API_KEY`, `ABUSEIPDB_RU_API_KEY`), never in the tree
- [ ] `tools/live-abuseipdb.php` answers once, and the quota window is understood
- [ ] the second provider is configured as a fallback

## 6. Dashboard

- [ ] `admin.password_hash` set from the environment; an empty hash disables login
- [ ] `DB_HOST`, `DB_USER`, `DB_PASS` and `DB_NAME` set in the environment — the panel refuses to start otherwise
- [ ] HTTPS only, `cookie_secure` resolved from `$_SERVER['HTTPS']` (or set to `true` by `config/production.php`)
- [ ] `admin.allowed_ips` filled (the panel warns while it is empty)
- [ ] `admin.totp_secret` configured if the panel is reachable from outside a trusted network; it must be valid base32 decoding to at least 16 bytes (invalid secrets fail at startup), and accepted codes are single-use
- [ ] a custom external config is allowed explicitly via `PHP_SHIELD_CONFIG_DIR` (`PHP_SHIELD_CONFIG` must stay inside the project or that directory)
- [ ] verify the admin login limiter/lockout fail-closed behaviour (503 on unavailable state) and keep the visitor path fail-open
- [ ] optionally configure `geoip` (local CIDR,ISO CSV), `rule_feed` (Ed25519 key + `tools/rules-feed.php` cron + `cache_file`) and a read-only malware scan (`tools/malware-scan.php`)
- [ ] keep `admin.reject_breached_passwords` off unless outbound HTTPS to `api.pwnedpasswords.com` is allowed; it fails open on errors
- [ ] if using `Support\WebAuthn` for passkeys, store credentials only after authenticated admin actions, validate origin/RP ID and persist the signature counter
- [ ] path restricted at the web-server level (allowlist, VPN or HTTP auth)
- [ ] no secret in the dashboard's configuration file (`/public/admin/config.php` is git-ignored)
- [ ] review the admin audit log (`admin_*` incidents) after the first login

## 7. Headers and response

- [ ] `SecurityHeaders::send()` called early in the request
- [ ] the 403/429 response body is JSON or HTML as your clients expect — `inspect()` gives you the
      status, the reason and a detail string

## 8. Enforce, then watch

- [ ] switch to `mode = block`
- [ ] watch the 403/429 rate for a day; an unexpected spike is a false positive, not a win
- [ ] add the monitor to your alerting: incident rate, block count, reputation provider errors
- [ ] document the rollback: one configuration key back to `monitor`

## Rollback

```php
$config['mode'] = 'monitor';   // stop blocking immediately, keep observing
```

Nothing else changes: blocks already issued stay until they expire, and `unblockIp()` clears them if
you need that too. There is no migration to undo.
