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

## Security review — PHP Shield 2.2.0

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

---

## Security review — PHP Shield 2.2.1 (external audit remediation)

Scope: follow-up audit of commit `bb73a9a` (2.2.0): all 43 files under `src/`,
`public/admin/index.php`, configuration, migrations, tools and the integration adapter.
The remediation was tracked as V-01…V-14; all fourteen are fixed below, none is accepted as
an open risk.

| ID | Severity | Area | Finding | Resolution |
|---|---|---|---|---|
| V-01 | High | `Ip/IpResolver`, `Middleware/Shield` | Forwarded-chain handling dropped malformed hops instead of stopping; incidents did not retain the raw transport peer for comparison | Fixed: a malformed/non-IP hop to the right of a candidate breaks the chain and falls back to `REMOTE_ADDR`; every Shield incident context now records resolved `client_ip` and raw `remote_addr`; multi-hop spoof and malformed-hop tests added |
| V-02 | High | `Admin/AdminDashboard`, `Storage/MysqlBlockStore` | Admin failure counter/lockout lived in the attacker's session, and the login limiter failed open on backend errors | Fixed: persistent `php_shield_admin_login_attempts` guard (`AdminLoginStoreInterface`) survives session loss; `StrictRateLimiterInterface::allowStrict()` makes admin login fail closed, logs the outage and returns 503; session lockout remains as defense in depth |
| V-03 | High | `Support/Totp`, `Admin/AdminDashboard` | A TOTP code could be replayed during its 90 s tolerance window | Fixed: `Totp::verifyWithCounter()` returns the matched step; `claimTotpCounter()` atomically stores the highest accepted step in `php_shield_totp_counters` per secret hash (session fallback for custom stores); replay from a fresh session fails, next step succeeds |
| V-04 | Medium | `Ip/IpResolver` | `X-Real-IP` precedence was not pinned and proxy overwrite requirements were undocumented | Fixed/verified: `X-Real-IP` is used only when `X-Forwarded-For` is absent; tests cover non-proxy and present-XFF cases; docs require overwriting `X-Real-IP` |
| V-05 | Medium | `public/admin/index.php`, `tools/reputation-worker.php` | `PHP_SHIELD_CONFIG` could point at any PHP file | Fixed: `Support\ConfigPath` resolves via `realpath()` and requires the file inside the project or an operator-approved `PHP_SHIELD_CONFIG_DIR`; admin returns 500, worker exits 2, both log the rejection |
| V-06 | Medium | `Admin/AdminAccess`, `Admin/AdminDashboard`, `Support/Totp` | A malformed or short `admin.totp_secret` was accepted silently and broke login | Fixed: non-empty secrets must be valid base32 and decode to at least 16 bytes (RFC 4226); invalid secrets raise `ConfigurationException` at construction |
| V-07 | Medium | `Middleware/Shield` | Recursive decoding branched without a byte budget | Fixed: 24-step cap plus a four-times-input total-byte budget, O(1) queue head and `seen` set; NUL trimming equal to its parent does not enqueue a branch; pathological mixed/triple-encoded payloads are regression-tested |
| V-08 | Low | `Middleware/Shield`, `config/default.php` | Caller-facing `findings` exposed matched detection rule names | Fixed: default returns the generic `security_policy_violation`; detailed names remain in the incident journal; `expose_findings = true` restores the detailed list |
| V-09 | Low | `Detection/SqlInjectionRule` | The `CASE WHEN … THEN` regex used a backtracking bounded class on long input | Fixed: tempered negative lookahead stops before `THEN`, possessive `{0,80}+` prevents backtracking; still matches normal forms and enforces the 80-character gap |
| V-10 | Low | `Middleware/Shield` | Oversized bodies were read before `max_body_scan_bytes` truncated them | Fixed: a declared `Content-Length` above the limit skips `php://input`; unknown/within-limit lengths keep the bounded reader; explicit fifth-argument bodies still scan up to the limit |
| V-11 | Low | `Ip/IpResolver` | IPv4-mapped IPv6 had a different storage key from IPv4 | Fixed: `normalize()` uses `inet_ntop(inet_pton())` canonicalisation; IPv4-mapped prefixes become dotted IPv4; migration note for existing block rows is in `migrations/schema.sql` |
| V-12 | Low | `RateLimiting/DatabaseRateLimiter`, `RedisRateLimiter` | Fixed windows allowed boundary bursts; Redis `INCR`/`EXPIRE` was not atomic | Fixed: weighted two-bucket sliding windows in both backends (`SlidingWindowCounter`), per-window MySQL bucket rows, and a single Redis Lua script updating window/hit/previous fields and TTL atomically; strict capability preserved for admin |
| V-13 | Low | `tools/reputation-worker.php` | The worker fell back to `root`/empty password/localhost/default DB | Fixed: explicit non-empty `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` required; missing variables exit 2 before any connection attempt; subprocess regression tests |
| V-14 | Info | `Middleware/SecurityMiddleware` | `trusted_ips` accepted bare unspecified and `/0` entries, silently bypassing checks | Fixed: `trusted_ips` validates every entry eagerly and rejects invalid, unspecified (`0.0.0.0`/`::`) and catch-all `/0` ranges with `ConfigurationException`; tests cover IPv4/IPv6 |

## Verification performed

| Check | Command | Result |
|---|---|---|
| Unit tests | `composer test` (PHPUnit 10.5, PHP 8.5.14) | 222 tests, 568 assertions, green |
| Static analysis | `php -d memory_limit=1G vendor/bin/phpstan analyse --level=max` | 0 errors |
| Coding standard | `composer cs-check` | clean |
| Syntax | `php -l` over `src`, `tests`, `config`, `examples`, `public`, `tools` | 0 errors |
| Database | `php -d extension=mysqli tools/db-selftest.php php_shield_test` on MySQL 9.7.2 | ALL DB CHECKS PASSED (new admin-attempt/TOTP tables, strict limiter path, cleanup counters, sliding-window buckets) |

Regression tests named in the remediation live in `IpResolverTest`, `ShieldTest`,
`AdminDashboardTest`, `TotpTest`, `ConfigPathTest`, `CandidateBudgetTest`,
`SlidingWindowCounterTest`, `RequestBodyLimitTest`, `ReputationWorkerStartupTest`,
`DetectionRulesTest` and `SecurityMiddlewareTest`.

## Upgrade notes — 2.2.1

- Apply `migrations/schema.sql` when `auto_migrate = false`: it adds
  `php_shield_admin_login_attempts` and `php_shield_totp_counters`. The
  `php_shield_rate_counters` schema is unchanged; old counter rows are ignored and pruned normally.
- `IpResolver` now canonicalises IPv6 and maps `::ffff:a.b.c.d` to `a.b.c.d`. Existing blocks
  recorded under the old spelling will not match; review/merge them using the SQL note in
  `migrations/schema.sql`. Historical incident rows may remain as recorded.
- Set `PHP_SHIELD_CONFIG_DIR` if the dashboard or reputation worker must load a config from
  outside the project root. Default configs continue to load unchanged.
- Leave `expose_findings` at its new default `false` unless a caller depends on old rule names;
  the incident journal always keeps the detailed names.
- The frontend request path stays fail-open (ADR-006). Admin authentication is the deliberate
  fail-closed exception: unavailable lockout state or limiter denies the login and is logged.


---

## Security review — PHP Shield 3.0.0 (Wordfence/iya.ru parity)

Scope: new parity features added after 2.2.1 and the 3.0.0 changes around them: detection rules,
`PathMatcher`, `IpRangeList`, `CrawlerVerifier`, `SsrfGuard`, `CurlTransport`, `MalwareScanner`,
`PasswordPolicy`/`PasswordHasher`, `BreachedPasswordChecker`, `GeoIp\CsvCountryResolver`,
`Detection\RuleFeed` and `Support\WebAuthn`. Method: manual review, PHPStan level max, adversarial
unit tests and composer audit (no production dependencies).

| ID | Severity | Area | Finding | Resolution |
|---|---|---|---|---|
| W-01 | High | `Support/PathMatcher`, `Middleware/Shield` | `whitelisted_paths` could match non-canonical, percent-encoded, dot-segment or repeated-slash paths; `parse_url()` failures fell back to `/`, allowing scanning to be skipped on a differently parsed path | Fixed: `PathMatcher::matchesRequestUri()` requires an origin-form canonical path and rejects `%`, `..`, `.`, `//`, backslashes and control characters; request-path tests cover traversal, encoded and `//` URIs |
| W-02 | Medium | `Ip/SsrfGuard`, `ThreatIntel/CurlTransport` | DNS was checked before cURL resolved it again (DNS rebinding), and environment proxies could bypass the destination check | Fixed: `SsrfGuard::resolveSafeUrl()` returns checked public addresses; `CurlTransport` pins them with `CURLOPT_RESOLVE`, disables proxies, requires HTTPS and pins port handling |
| W-03 | Medium | `ThreatIntel/CurlTransport` | Header names/values were concatenated into `CURLOPT_HTTPHEADER` without CRLF validation | Fixed: names must match `[A-Za-z0-9-]+` and values must not contain CR/LF/NUL; tests cover both cases |
| W-04 | Low | `ThreatIntel/BreachedPasswordChecker` | Cache errors could escape and fail an admin login instead of failing open | Fixed: cache reads/writes catch `Throwable` and fall back to the provider answer; regression test uses a throwing cache |
| W-05 | Low | `ThreatIntel/CurlTransport` | PHP 8.5 deprecated `curl_close()` (no-op since PHP 8.0) and emitted a deprecation | Fixed: removed the call; the suite is deprecation-clean on PHP 8.5 |

## Verification performed

| Check | Command | Result |
|---|---|---|
| Unit tests | `php vendor/bin/phpunit --colors=never` (PHP 8.5.14) | 296 tests, 816 assertions, OK |
| Static analysis | `php vendor/bin/phpstan analyse --memory-limit=1G` (level max) | 0 errors |
| Coding standard | `composer cs-check` | 0 files to fix |
| Dependencies | `composer audit --locked` | no advisories |
| PHP requirement | `composer.json`, CI, all docs | PHP 8.5.14+; verification environment is PHP 8.5.14 |
| Database | `tools/db-selftest.php` | not run in this review: no MySQL credentials (`MYSQL_PWD` unset); script checks counted at 39 |

Residual risks are listed in `wiki/14-Security.md` (items 13–16 cover GeoIP data trust, feed signing key
custody, WebAuthn attestation/counter storage, and direct-only outbound transport).

---

## Security review — PHP Shield 3.0.1 (deep follow-up audit)

Scope: all request-path modules after 3.0.0: `Middleware/Shield`, `Admin/*`, `public/admin/index.php`,
`Detection/CommandInjectionRule`, `GeoIp/CsvCountryResolver`, `Detection/RuleFeed`, `Support/*`,
`Scanner/MalwareScanner`, `Ip/IpRangeList` and `ThreatIntel/ReputationChecker`. Method: manual review,
adversarial PHP snippets, timing measurements, PHPStan level max and the full unit suite on PHP 8.5.14.

| ID | Severity | Area | Finding | Resolution |
|---|---|---|---|---|
| D-01 | Critical | `public/admin/index.php`, `Admin/AdminDashboard` | `block`/`unblock` checked CSRF before authentication; a CSRF token was rendered on the login page, so an unauthenticated request could change blocks | Fixed: the POST action gate requires `isAuthenticated()` before `logout`/`block`/`unblock`, and `blockIp()`/`unblockIp()` refuse unauthenticated calls too; regression test covers both directions |
| D-02 | High | `public/admin/index.php`, `Admin/AdminDashboard` | `REQUEST_URI` was used as a `Location` target after only a path check; `//evil.example` parsed as an empty path and external or dot-segment targets were not rejected | Fixed: `AdminDashboard::safeRedirectPath()` rejects non-origin-form, scheme-relative, backslash, control-character, encoded separator/dot and `..` targets; tests cover each variant |
| D-03 | High | `Detection/CommandInjectionRule` | The `$(...)` pattern used an unbounded `[^\s)]*`; a repeated `$(` payload caused quadratic backtracking (measured 4 s at 200 KB before the fix) | Fixed: subshell, backtick and `${IFS}` tails are bounded (`{0,128}`/`{0,256}`); 64 KB regression test completes well under 0.5 s on PHP 8.5.14 |
| D-04 | High | `Middleware/Shield` | GeoIP and crawler checks ran before rate limiting; in `block` mode GeoIP denied every request without creating a block and journaled every one, flooding the journal | Fixed: rate limiting runs before GeoIP/crawler; journal writes use the incident throttle in every mode; block-mode flood tests pin one incident per window |
| D-05 | Medium | `Middleware/Shield` | `challenge` mode created an IP block for bad reputation and suspicious User-Agent findings, contradicting the documented "refuse without blocking" contract | Fixed: both paths return `403 challenge_required` without `blockIp()`; GeoIP/crawler challenge paths already did; tests cover reputation and UA |
| D-06 | Medium | `Support/WebAuthn` | Recursive CBOR decoding had no depth limit, registration accepted payloads without the UP flag (`0x01`) and RSA keys smaller than 2048 bits | Fixed: `MAX_CBOR_DEPTH = 16`, registration/assertion size caps, registration requires `UP|AT` (`0x41`) and RSA moduli must be at least 256 bytes; tests cover depth, oversized payload and missing UP |
| D-07 | Medium | `Scanner/MalwareScanner` | Any NUL byte skipped the whole content scan, allowing a NUL-padded webshell to bypass signatures | Fixed: NUL bytes are stripped and the remaining content is scanned; regression test includes a NUL-padded `eval(base64_decode(...))` |
| D-08 | Medium | `Support/Config` | `nestedString()`, `nestedInt()` and `nestedBool()` returned defaults for present values of the wrong type, silently disabling options such as GeoIP | Fixed: present wrong-typed values raise `ConfigurationException`; missing/null keys still return defaults; three regression tests added |
| D-09 | Medium | `ThreatIntel/ReputationChecker` | `lookup()` did not catch exceptions from custom cache/queue backends, letting a storage outage throw into the request path | Fixed: `lookup()` catches `Throwable`, logs, and returns `null`; test uses a throwing cache |
| D-10 | Low | `Support/PayloadRedactor` | camelCase `creditCard`/`cardNumber` keys were not redacted, and a long string ending in `...[truncated]` bypassed the length cap | Fixed: card/credit substrings and tokens added; suffix exemption removed; tests cover both |
| D-11 | Medium | `GeoIp/CsvCountryResolver`, `Detection/RuleFeed` | The CSV resolver parsed and sorted the whole GeoIP export on every request (146 ms at 50k rows), and the rule feed re-read and re-verified the cache each request; `RuleFeed` did not check sodium before use | Fixed: in-process caches keyed by path, mtime and size (bounded to 8 entries); `RuleFeed` validates sodium at construction |
| D-12 | Low | `Ip/IpRangeList` | An exact IPv6 range stored in non-canonical notation (`2001:0db8:0:0:0:0:0:1`) did not match the canonical client address | Fixed: exact ranges are canonicalised before comparison; regression test covers both spellings |
| D-13 | Low | `Admin/AdminAccess` | `admin.allowed_ips` accepted catch-all (`0.0.0.0/0`, `::/0`) and bare unspecified (`0.0.0.0`, `::`) entries | Fixed: such entries raise `ConfigurationException`; looped regression test covers all four forms |

## Verification performed — 3.0.1

| Check | Command | Result |
|---|---|---|
| Unit tests | `C:\tools\php8514\php.exe vendor\bin\phpunit --colors=never` (PHP 8.5.14) | 296 tests, 816 assertions, OK |
| Static analysis | `php vendor/bin/phpstan analyse --memory-limit=1G` (PHP 8.5.14, level max) | 0 errors |
| Coding standard | `php vendor/bin/php-cs-fixer fix --dry-run --diff --allow-risky=yes` | 0 of 111 files to fix |
| Syntax | `php -l` over `src`, `tests`, `config`, `public`, `tools` | 0 errors |
| Dependencies | `composer audit --locked` | checked, no advisories |
| Database | `tools/db-selftest.php` | not run: no MySQL credentials (`MYSQL_PWD` unset) and the PHP 8.5.14 CLI has no mysqli extension loaded |

Residual risks are unchanged: WebAuthn attestation statements are intentionally not validated (the
library verifies possession via assertion signatures, and registration still belongs behind an
authenticated admin action), and the GeoIP CSV/rule-feed cache remain in-process only per PHP worker.
