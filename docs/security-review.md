# Security review — PHP Shield 2.0.0

Scope: every PHP file in `src/`, `public/admin/`, `config/default.php`, `migrations/schema.sql`.
Method: manual review, static analysis at PHPStan level max, unit tests (no services), a database
integration test against MySQL 9.7.2 and a live AbuseIPDB check.

Baseline before the review: PHPUnit 22 tests green, **PHPStan level max reported 50 errors** (the CI
`phpstan` job was therefore red), `composer cs-check` aborted because the fixer config used a risky
rule without `setRiskyAllowed(true)`.

## Findings

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| F-01 | High | `Ip/IpResolver` | `X-Forwarded-For` was read from the **left**, so a client could choose its own address; combined with any `trusted_ips` entry this bypassed every check (trusted addresses return early) | Fixed |
| F-02 | High | `public/admin`, `Admin/AdminDashboard` | No CSRF token on block/unblock/logout; login had no throttle; session id was not regenerated on login; cookies lacked `SameSite`/`HttpOnly` | Fixed |
| F-03 | High | `public/admin` | The dashboard rendered the whole configuration, including `admin.password_hash` and `redis.password` | Fixed |
| F-04 | Medium | `Storage/MysqlBlockStore` | `json_encode(..., JSON_THROW_ON_ERROR)` on attacker-controlled context: one invalid UTF-8 byte raised `JsonException` while handling a threat, turning detection into a 500 | Fixed |
| F-05 | Medium | `RateLimiting/DatabaseRateLimiter` | `get_result()` result was used unchecked: `fetch_assoc()` on `false` is a fatal error whenever the statement failed | Fixed |
| F-06 | Medium | `MysqlBlockStore`, `DatabaseRateLimiter` | `CREATE TABLE IF NOT EXISTS` ran on **every request** (constructor) — DDL latency and CREATE privileges at runtime | Fixed (`auto_migrate`, default off in production) |
| F-07 | Medium | whole library | Percent-encoded payloads (`%3Cscript%3E`) were not decoded before matching, and `REQUEST_URI` was never scanned | Fixed |
| F-08 | Medium | `config/default.php` | Default mode was `block` while the docs demand "start in monitor"; default `trusted_ips` included every private range, silently exempting whole networks | Fixed |
| F-09 | Medium | `Middleware/SecurityMiddleware` | A rate-limit breach blocked the address for `block_duration` (1 h) — self-inflicted DoS for anyone behind shared NAT | Fixed (`rate_limit_block_duration`, 300 s) |
| F-10 | Medium | config handling | An unknown `mode` (e.g. `blocks`) silently disabled blocking; wrong types were cast blindly | Fixed (`Support\Config` throws) |
| F-11 | Low | `Storage/MysqlBlockStore` | `expires_at` was written with PHP's clock but compared with MySQL's `NOW()`; when the processes sit in different time zones a fresh block expired immediately (reproduced on MySQL 9.7.2) | Fixed (database clock) |
| F-12 | Low | `support/SecurityHeaders` | No validation of header names/values — a CRLF in a value is a response-splitting hazard | Fixed |
| F-13 | Low | `Support/PayloadRedactor` | Unbounded recursion; objects were passed through untouched | Fixed (depth limit, objects replaced) |
| F-14 | Low | `Detection/CommandInjectionRule` | The backtick pattern matched any `` `text` `` in prose (false positives on documentation) | Fixed (command name required) |
| F-15 | Low | `migrations/schema.sql` | Drifted from the runtime DDL: `INT` vs `BIGINT UNSIGNED`, `VARCHAR(50)` vs `64`, different index names | Fixed |
| F-16 | Low | `phpstan.neon` | `src/Admin` was excluded from analysis — the file with the most logic was the least checked | Fixed |
| F-17 | Info | `public/admin` | `header('Location: ' . $_SERVER['PHP_SELF'])` (attacker-influenced) and `@new mysqli` (which throws, not returns, on PHP ≥ 8.1) | Fixed |

## Verification performed

| Check | Command | Result |
|---|---|---|
| Unit tests | `composer test` | 120 tests, 273 assertions, green |
| Static analysis | `composer phpstan` (level max, `src` incl. `Admin`) | 0 errors |
| Coding standard | `composer cs-check` | clean |
| Syntax | `php -l` over `src`, `tests`, `config`, `examples`, `public`, `tools` | 0 errors |
| Database | `php -d extension=mysqli tools/db-selftest.php php_shield_test` on MySQL 9.7.2 | 21 checks passed (blocks, severities, incidents, counters, cleanup, rate limiter, reputation cache, table set) |
| Live AbuseIPDB.com | `php tools/live-abuseipdb.php 8.8.8.8` | `score=0 whitelisted=yes isp=Google LLC` |
| Live AbuseIPDB.com | `php tools/live-abuseipdb.php 118.25.6.39` | `score=0 reports=2 country=CN isp=Tencent Cloud` |
| AbuseIPDB.ru | contract tests against real response samples | parser, URL, `Key:` header, 401/422/429 all covered; **the live host does not answer (TLS handshake fails) as of 2026-11-07** |

## Regression coverage added

- `IpResolverTest` — spoofed left-most entry, multi-hop chains, invalid hops, non-IP `REMOTE_ADDR`.
- `ShieldTest` — blocked/trusted/monitor/challenge flows, URI scanning, encoded payloads, deduplication, failed-attempt escalation, reputation block/flag/whitelist/outage.
- `SecurityMiddlewareTest` — severity lifetimes, explicit TTL, permanent blocks, trusted addresses, counters, cleanup.
- `AbuseIpDbProviderTest`, `ReputationCheckerTest` — envelope parsing, base URL and header, private-address short circuit, cache, provider fallback, breaker, quota window.
- `AdminDashboardTest` — authentication, lockout, CSRF rotation, masked configuration.
- `ConfigTest`, `SecurityHeadersTest`, `PayloadRedactorTest`, `DetectionRulesTest` — validation, header injection, depth limits, positive/negative rule cases.

## Residual risks and open items

1. **Signature detection is not a WAF.** Obfuscated payloads that stay syntactically legal will pass. Use prepared statements and output encoding first.
2. **Reputation is advisory.** A score below `block_score` never blocks by design; a compromised AbuseIPDB entry cannot lock a visitor out below the threshold.
3. **Fail-open is a deliberate trade-off** (ADR-006). During a database outage no new block is recorded.
4. **AbuseIPDB.ru is untested live** — the host was unreachable; only the contract (fixtures, header, URL, error codes) is verified. Re-run `tools/live-abuseipdb.php --provider=ru` once the service is up.
5. **Redis failure returns "allowed"** — documented, configurable only by implementing `RateLimiterInterface`.
6. **`DatabaseRateLimiter` is not atomic** (count-then-insert). For strict limits use Redis; the overshoot equals the number of in-flight requests.

---

# Security review — PHP Shield 2.2.0

Scope: `src/`, `public/admin/`, `config/`, `migrations/schema.sql`, `tools/db-selftest.php`.
Method: manual review, PHPStan level max, the full unit suite and adversarial payload tests. The
review combined an internal audit with the findings reported by an external Grok audit.

## Findings

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| S-01 | High | `Detection/*` | Signature rules were bypassable with SQL comments and versioned comments, time-based functions, `CHAR()`/`CONCAT()`/hex, `on*` handlers, `data:`/`srcdoc`, newline/subshell/`${IFS}` commands, encoded traversal, and `data://`/`expect://`/`phar://`/`zip://` wrappers | Fixed; adversarial tests added |
| S-02 | High | `public/admin`, `Admin/AdminDashboard` | The login POST skipped CSRF validation; the CSRF token was not rotated after block/unblock | Fixed |
| S-03 | High | `public/admin` | Database credentials fell back to `root`/an empty password | Fixed; all `DB_*` variables required |
| S-04 | High | `Admin/AdminDashboard` | Login throttling was session-only; no audit log; no 2FA | Fixed; IP rate limit, `admin_*` journal, optional TOTP |
| S-05 | Medium | `Middleware/Shield` | Double/triple URL-encoding and HTML entities bypassed detection; parameter names, raw body/JSON and extra headers were not scanned | Fixed |
| S-06 | Medium | `Middleware/Shield` | `challenge_threshold` was ignored in `challenge` mode | Fixed |
| S-07 | Medium | `Ip/IpResolver` | `trusted_proxies` accepted `0.0.0.0/0`, `::/0` and invalid CIDRs — full client-IP spoofing if misconfigured | Fixed; `ConfigurationException` |
| S-08 | Medium | `Middleware/Shield`, `Support/PayloadRedactor` | Monitor/flag findings could flood the journal; payload context was unbounded | Fixed; throttle and array caps |
| S-09 | Medium | `ThreatIntel/*ReputationQueue` | The reputation queue could grow without bound | Fixed; `ip_reputation.max_queue` |
| S-10 | Medium | `RateLimiting/DatabaseRateLimiter` | One row per request and a non-atomic count-then-insert | Fixed; fixed-window atomic counter table |
| S-11 | Medium | `config/default.php`, admin UI | The IP allowlist was off by default with no warning | Fixed; panel warning and production preset |
| S-12 | Medium | `public/admin`, `config/*` | The dashboard ran DDL regardless of `auto_migrate`; no production preset existed | Fixed |
| S-13 | Low | `Storage/MysqlBlockStore`, `Admin/AdminDashboard` | A temporary block with duration `0`/`null` became permanent | Fixed; temporary blocks default to 3600 s or are ignored |
| S-14 | Low | `Support/PayloadRedactor` | Sensitive key variants (`pass`, `userPass`, `access_key`, `otp`, …) were not redacted | Fixed |
| S-15 | Low | `public/admin`, `Admin/NativeSession` | The `Location` header used unsanitized `REQUEST_URI`; strict session mode was not enabled | Fixed |

## Verification performed

| Check | Command | Result |
|---|---|---|
| Unit tests | `composer test` (PHPUnit 10.5) | 184 tests, 462 assertions, green |
| Static analysis | `php vendor/bin/phpstan analyse --memory-limit=1G` (level max) | 0 errors |
| Coding standard | `composer cs-check` | clean |
| Syntax | `php -l` over `src`, `tests`, `config`, `public`, `tools` | 0 errors |
| Database | `php -d extension=mysqli tools/db-selftest.php php_shield_test` | not run in this review environment: no MySQL credentials were available (`MYSQL_PWD` unset); the script now covers `php_shield_rate_counters` and the queue cap |

## Regression coverage added

- `DetectionRulesTest` — 15 adversarial and negative cases across all six rules (comments, time-based SQL, modern XSS, shell separators, encoded traversal, stream wrappers, more scanners).
- `ShieldTest` — double encoding, HTML entities, parameter-name scanning, extra headers, raw JSON/plain bodies, challenge threshold, monitor/rate-limit throttling, sensitive snippet redaction.
- `AdminDashboardTest`, `TotpTest` — TOTP RFC 6238 vector, required TOTP, IP login rate limit, audit records, temporary/permanent block duration.
- `IpResolverTest`, `CidrMatcherTest`, `AdminAccessTest` — catch-all/invalid proxy rejection, CIDR validation, spoofed header with port, invalid allowlist.
- `PayloadRedactorTest`, `SecurityMiddlewareTest` — additional sensitive keys, array cap, idempotent truncation, context redaction, zero-duration block.

## Residual risks — 2.2.0

1. **Signature detection is not a WAF.** Obfuscated but syntactically legal payloads still pass; 2.2 widened the patterns and decode depth, it did not turn the library into a parser.
2. **Reputation is advisory.** Below `block_score` nothing blocks by design.
3. **Fail-open is a deliberate trade-off** (ADR-006).
4. **AbuseIPDB.ru remains verified by contract, not live.**
5. **`DatabaseRateLimiter` uses a fixed window** with a follow-up read; use Redis where precision matters.
6. **`scan_raw_body` reads `php://input` only in web SAPIs** (or when the caller passes the body as the fifth `inspect()` argument); long bodies are truncated.
7. **TOTP 2FA and the IP allowlist are optional**; the panel warns while the allowlist is empty and enforces TOTP only when configured.
