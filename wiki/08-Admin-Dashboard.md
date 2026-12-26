# Admin dashboard
**English** · [Русский](08-Admin-Dashboard.ru.md) · [Deutsch](08-Admin-Dashboard.de.md) · [Español](08-Admin-Dashboard.es.md) · [中文](08-Admin-Dashboard.zh.md) · [हिन्दी](08-Admin-Dashboard.hi.md)

`public/admin/index.php` is a single-file dashboard over the same state API the application uses.

It shows:

- statistics: incidents by type and severity, top addresses, active block count;
- the active blocks, with the ability to block and unblock manually;
- the effective configuration with passwords, tokens and keys masked.

## Security model

| Control | Behaviour |
|---|---|
| Authentication | `admin.username` plus `admin.password_hash`; an empty hash disables login entirely |
| Breached password check | optional Have I Been Pwned k-anonymity lookup (`admin.reject_breached_passwords`); disabled by default, fails open on provider and cache errors |
| Two-factor authentication | optional TOTP (`admin.totp_secret`, RFC 6238, 30 s, 6 digits) enforced when configured; secret must be valid base32 decoding to ≥16 bytes, and each time-step is single-use via `php_shield_totp_counters` |
| Login throttling | IP throttle through the rate limiter (`admin.login_limit` / `admin.login_window`, 5 attempts per 300 s) is fail-closed for admin login; a persistent server-side lockout in `php_shield_admin_login_attempts` (5 failures → 5 min, survives cookie loss) plus the session lockout as defense in depth |
| Session | id regenerated on login, strict session mode, idle timeout `admin.session_timeout` (1 h) |
| Cookie | `HttpOnly`, `SameSite=Strict` by default, `Secure` on HTTPS |
| CSRF | every POST, including login, carries a per-session token that rotates after each successful state change |
| Audit log | login success/failure, logout, block and unblock are recorded as `admin_*` incidents with the client IP and shown in the panel |
| Database credentials | `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` are required from the environment; no fallback to `root` or an empty password |
| IP allowlist | `admin.allowed_ips`; empty is disabled and the panel shows a warning |
| Output | the configuration dump masks credentials before rendering; incident context is HTML-escaped |

The masked dump is not a licence to put a secret in the configuration file: read keys from the
environment and keep the admin file outside version control (`.gitignore` already excludes
`/public/admin/config.php`).

## Enabling it

```bash
php -r "echo password_hash(getenv('PHP_SHIELD_ADMIN_PASSWORD'), PASSWORD_DEFAULT), PHP_EOL;"
```

```php
$config['admin'] = [
    'enabled' => true,
    'username' => 'admin',
    'password_hash' => getenv('PHP_SHIELD_ADMIN_HASH'),
    'session_timeout' => 3600,
    'cookie_samesite' => 'Strict',
    'cookie_secure' => null,          // null = decide from $_SERVER['HTTPS']
    'login_limit' => 5,               // IP login attempts per window
    'login_window' => 300,            // seconds
    'totp_secret' => '',              // optional base32 TOTP secret
    'reject_breached_passwords' => false, // optional HIBP k-anonymity check on login
    'allowed_ips' => [],              // empty = no IP restriction (default, warning shown)
];
```

`public/admin/index.php` reads `DB_HOST`, `DB_USER`, `DB_PASS` and `DB_NAME` from the environment; it
refuses to start (HTTP 500) if any of them is missing or empty. `config/production.php` reads
`PHP_SHIELD_ADMIN_HASH`, `PHP_SHIELD_ADMIN_TOTP_SECRET` and `PHP_SHIELD_ADMIN_ALLOWED_IPS`.
An optional `PHP_SHIELD_CONFIG` override must resolve inside the project root (or inside
`PHP_SHIELD_CONFIG_DIR`); otherwise the panel logs the rejection and returns 500. When the login
limiter or persistent auth store fails, login is denied with 503 and logged; visitor traffic keeps
the separate fail-open contract.

## Two-factor authentication

Set `admin.totp_secret` to the base32 secret of an authenticator app (at least 16 decoded bytes). The
login form then asks for a 6-digit code; a wrong, missing or replayed code fails the login and counts
toward the lockout. The highest accepted time-step is stored per secret, so a captured code cannot be
used again in the tolerance window even from a fresh session; a code from the next window works.
An invalid base32 or too-short secret raises `ConfigurationException` at construction. Leave the key
empty to disable 2FA.

## IP allowlist

The gate is **off by default**: an empty `admin.allowed_ips` lets everyone reach the login form, which
still needs the password hash, and the panel shows a warning while the list is empty. Fill the list
and the panel answers `403` to any other address — before the dashboard opens a database connection.
Entries are validated eagerly; an invalid CIDR raises `ConfigurationException`.

```php
'allowed_ips' => [
    '203.0.113.0/24',   // office network
    '198.51.100.7',     // jump host (/32)
    '2001:db8::/32',    // IPv6
],
```

- IPv4 and IPv6 CIDR are both accepted; a bare address means `/32`;
- a single string (`'203.0.113.0/24, 198.51.100.7'`) works too, which suits environment-driven config;
- behind a proxy, add the proxy to `trusted_proxies` — the gate resolves the client address through the
  same rules as the shield, and an untrusted `X-Forwarded-For` is ignored on purpose;
- an unreachable panel is worse than a restricted one: keep the break-glass path (web-server auth or a
  VPN) in mind before you enable the list, and verify from a network that *is* on it.

Quick check without a browser:

```php
$access = new Deynekin\PhpShield\Admin\AdminAccess($config);
$access->allows('203.0.113.9');   // true
```

Serve it over HTTPS only, and restrict the path at the web-server level as well: an IP allowlist, a
VPN, or HTTP authentication in front of it. The form is only as strong as the password, and the
password is the only thing between an attacker and a "block permanently" button.

## Operating it

- **Unblock after a false positive.** Find the address in active blocks, unblock it, then tune the rule
  that fired (see [Detection rules](03-Detection-Rules.md)).
- **Permanent blocks are for reviews, not for reflexes.** Check the journal first: a repeated address
  with many low-severity findings is a scanner; a single finding from a customer network is usually a
  false positive.
- **The configuration view is a diagnostic.** If the dashboard shows `mode = monitor` while you
  expected blocking, the deployed configuration is not the one you think.

## Audit log

Admin actions write `admin_login_success`, `admin_login_failed`, `admin_logout`, `admin_block` and
`admin_unblock` incidents (with `client_ip` in the context); the latest 20 are listed on the
dashboard. Failed-login records are throttled per address so a brute-force attempt cannot flood the
journal.

## Not included on purpose

- multi-user accounts and roles — the dashboard is a single-operator tool;
- editing configuration from the browser — a web form that rewrites the security configuration is a
  privilege-escalation surface;
- issuing API tokens — integrate the state API in your own admin instead.
