# Security
**English** · [Русский](14-Security.ru.md) · [Deutsch](14-Security.de.md) · [Español](14-Security.es.md) · [中文](14-Security.zh.md) · [हिन्दी](14-Security.hi.md)

## What the library promises

- Trusted addresses are never blocked and never counted.
- A single detection never produces a permanent ban.
- Infrastructure failures (database, Redis, reputation API) never block a visitor on the request
  path; they are logged. Admin login is the deliberate fail-closed exception: an unavailable login
  limiter or persistent lockout store denies login (HTTP 503) and is logged.
- Secrets are never written to logs or rendered by the dashboard; incident context is redacted and
  admin actions are journaled as `admin_*` records.
- Admin login is throttled by IP and a server-side failure counter (plus the session lockout as
  defense in depth), CSRF tokens rotate after state changes, and optional TOTP 2FA is enforced when
  configured; accepted TOTP time-steps are single-use.

These are the invariants to test a change against. `ShieldTest`, `SecurityMiddlewareTest` and
`AdminDashboardTest` encode them.

## Reporting a vulnerability

Do not open a public issue. Use GitHub private reporting for this repository
(<https://github.com/paulmann/PHP-Shield/security/advisories/new>) and include:

- affected version, a reproduction (request payload or configuration), observed and expected behaviour,
  and whether the issue is remotely exploitable;
- an initial answer arrives within three working days.

Please allow a reasonable window to ship a fix before publishing details. Credit is given in
`CHANGELOG.md` unless you prefer to stay anonymous. Full policy:
[SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md).

## The 2.0.0 review in one table

| ID | Severity | Finding | Status |
|---|---|---|---|
| F-01 | High | `X-Forwarded-For` was read from the left: a client could choose its own address and, matching `trusted_ips`, bypass every check | Fixed |
| F-02 | High | dashboard: no CSRF token on block/unblock/logout, no login throttle, session id not regenerated, cookies without `SameSite`/`HttpOnly` | Fixed |
| F-03 | High | the dashboard rendered the whole configuration, including the password hash and the Redis password | Fixed |
| F-04 | Medium | `json_encode(..., JSON_THROW_ON_ERROR)` on attacker-controlled context: one invalid UTF-8 byte raised an exception inside threat handling | Fixed |
| F-05 | Medium | `mysqli_result` used unchecked — `fetch_assoc()` on `false` was a fatal error | Fixed |
| F-06 | Medium | `CREATE TABLE IF NOT EXISTS` ran on every request (constructor DDL) | Fixed (`auto_migrate`, production default off) |
| F-07 | Medium | percent-encoded payloads were not decoded before matching; `REQUEST_URI` was never scanned | Fixed |
| F-08 | Medium | default mode was `block`; default `trusted_ips` exempted all private ranges | Fixed |
| F-09 | Medium | a rate-limit breach blocked for an hour, self-inflicted DoS behind NAT | Fixed (300 s) |
| F-10 | Medium | an unknown `mode` silently disabled blocking; types were cast blindly | Fixed (`Support\Config` throws) |
| F-11 | Low | block expiry used PHP's clock but was compared with MySQL's `NOW()` — fresh blocks expired immediately | Fixed (database clock) |
| F-12 | Low | no validation of header names/values in `SecurityHeaders` (response splitting) | Fixed |
| F-13 | Low | unbounded recursion in `PayloadRedactor` | Fixed |
| F-14 | Low | the backtick pattern matched any inline code in prose | Fixed |
| F-15 | Low | `migrations/schema.sql` drifted from the runtime DDL | Fixed |
| F-16 | Low | `src/Admin` was excluded from PHPStan — the file with the most logic was the least checked | Fixed |
| F-17 | Info | `PHP_SELF` in a `Location` header; `@new mysqli`, which throws rather than returning on PHP ≥ 8.1 | Fixed |

All seventeen are closed and each fixed defect has a regression test. The full review, with the
verification table and the live measurements, is
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md).

## The 2.2.0 review in one table

| ID | Severity | Finding | Status |
|---|---|---|---|
| S-01 | High | Signature rules were bypassable with SQL comments, versioned comments, time-based functions, `CHAR()`/`CONCAT()`, `on*` handlers, `data:`/`srcdoc`, encoded traversal and stream wrappers | Fixed (expanded rules + adversarial tests) |
| S-02 | High | Admin login skipped CSRF validation; the CSRF token did not rotate after block/unblock | Fixed |
| S-03 | High | Admin DB credentials fell back to `root`/an empty password | Fixed (all `DB_*` variables required) |
| S-04 | High | Admin login throttle was session-only; no admin audit log; no 2FA option | Fixed (IP rate limit, `admin_*` journal, optional TOTP) |
| S-05 | Medium | Double/triple URL-encoding and HTML entities bypassed detection; parameter names, raw body/JSON and extra headers were not scanned | Fixed |
| S-06 | Medium | `challenge_threshold` was ignored in `challenge` mode | Fixed |
| S-07 | Medium | `trusted_proxies` accepted `0.0.0.0/0`/`::/0` and invalid CIDRs — full client-IP spoofing if misconfigured | Fixed (`ConfigurationException`) |
| S-08 | Medium | Monitor/flag findings could flood the incident journal | Fixed (`incident_throttle_seconds`, array caps) |
| S-09 | Medium | Reputation queue could grow without bound | Fixed (`ip_reputation.max_queue`) |
| S-10 | Medium | `DatabaseRateLimiter` inserted one row per request; read-then-insert was not atomic | Fixed (fixed-window atomic counter table) |
| S-11 | Medium | Dashboard allowlist was off by default without a warning | Fixed (panel warning, production preset) |
| S-12 | Medium | Admin dashboard ran DDL regardless of `auto_migrate`; no production preset | Fixed |
| S-13 | Low | A temporary block with duration `0`/`null` became permanent | Fixed |
| S-14 | Low | `PayloadRedactor` missed several sensitive key shapes | Fixed |
| S-15 | Low | Admin `Location` header used unsanitized `REQUEST_URI`; no strict session mode | Fixed |

All fifteen are closed and covered by regression tests.

## The 2.2.1 external audit in one table

| ID | Severity | Finding | Status |
|---|---|---|---|
| V-01 | High | Malformed forwarded hops were skipped; incidents lacked the raw peer address | Fixed: strict right-to-left walk with `REMOTE_ADDR` fallback; incident context has `client_ip` and `remote_addr` |
| V-02 | High | Admin brute-force lockout lived in the attacker's session; limiter failed open | Fixed: persistent `php_shield_admin_login_attempts` lockout; fail-closed strict limiter on admin login (503 + log); session lockout kept |
| V-03 | High | Replayed TOTP codes were accepted during the tolerance window | Fixed: atomic per-secret highest-step claim in `php_shield_totp_counters` (session fallback); same code rejected, next step accepted |
| V-04 | Medium | `X-Real-IP` precedence was not pinned / proxy overwrite rules unclear | Fixed: use only when XFF is absent; tests and docs pin non-proxy/present-XFF cases; overwrite `X-Real-IP` |
| V-05 | Medium | `PHP_SHIELD_CONFIG` could load any PHP file | Fixed: `ConfigPath` requires `realpath()` inside project root or `PHP_SHIELD_CONFIG_DIR`; invalid override rejected/logged |
| V-06 | Medium | Invalid TOTP secret failed silently | Fixed: `ConfigurationException` unless valid base32 decoding to ≥16 bytes |
| V-07 | Medium | Decoding candidates could grow without a byte budget | Fixed: four-times-input total-byte budget + 24-step cap, no duplicate/NUL-only branch |
| V-08 | Low | Caller-facing `findings` exposed rule names | Fixed: generic `security_policy_violation` by default; `expose_findings = true` restores names; journal keeps details |
| V-09 | Low | Backtracking `CASE WHEN … THEN` SQL regex | Fixed: tempered possessive gap, no backtracking; long-tail and matching tests |
| V-10 | Low | Oversized request bodies were read before truncation | Fixed: declared `Content-Length` above the scan limit skips `php://input` |
| V-11 | Low | IPv4-mapped IPv6 had a different storage key | Fixed: canonical `inet_ntop(inet_pton())`; `::ffff:1.2.3.4` → `1.2.3.4`; migration note in `migrations/schema.sql` |
| V-12 | Low | Fixed windows allowed boundary bursts; Redis increment/expire not atomic | Fixed: weighted sliding windows, per-window MySQL buckets and atomic Redis Lua hash update |
| V-13 | Low | Reputation worker fell back to root/empty-password defaults | Fixed: explicit non-empty `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`; missing variables exit 2 |
| V-14 | Info | `trusted_ips` accepted unspecified and `/0` entries | Fixed: eager validation, `ConfigurationException` for invalid/unspecified/catch-all |

All fourteen are closed with regression tests; the full table and verification commands are in
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md).

## Wordfence / iya.ru parity additions (3.0.0)

- **Detection:** eight new rules (`xxe`, `ssti`, `nosql_injection`, `deserialization`,
  `webshell`, `header_injection`, `ssrf`, `probe_path`) close the gaps found in the Wordfence WAF
  categories and in iya.ru `ThreatDetection`/legacy `HackDetection`.
- **Access control:** `blocked_ranges` supports exact, CIDR, wildcard and linear IP ranges;
  `whitelisted_paths` skips scanning for explicitly listed URLs without disabling rate limits,
  blocks or reputation.
- **Crawler verification:** `Ip\CrawlerVerifier` checks claimed search-engine crawlers with FCrDNS
  and caches the outcome; spoofed crawler User-Agents are journaled or blocked.
- **Login hardening:** optional HIBP breached-password check, `Support\PasswordPolicy`,
  `Support\PasswordHasher` (Argon2id), plus the existing TOTP replay protection and persistent
  lockout.
- **Outbound protection:** `Ip\SsrfGuard` rejects private/loopback/metadata destinations and is
  enforced by `CurlTransport`.
- **Malware scanning:** `Scanner\MalwareScanner` and `tools/malware-scan.php` detect webshell
  signatures and obfuscated execution in application trees without modifying files.
- **GeoIP country blocking:** `GeoIp\CsvCountryResolver` with `geoip.blocked_countries` / `allowed_countries`; unknown countries fail open.
- **WebAuthn/passkeys:** `Support\WebAuthn` verifies ES256/RS256 registration and assertions with challenge, origin, RP ID and signature-counter checks (attestation statements are intentionally not validated).
- **Signed external rule feed:** `Detection\RuleFeed` verifies Ed25519 envelopes from `rule_feed.cache_file` on the request path; `tools/rules-feed.php` performs the network refresh.
- **Runtime:** PHP 8.5.14+ is required; PHPStan 2.2+ and CI run PHP 8.5.14.

### 3.0.0 audit findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| W-01 | High | `whitelisted_paths` could match non-canonical, encoded or dot-segment URIs (and malformed URIs fell back to `/`), skipping scanning | Fixed: `PathMatcher::matchesRequestUri()` rejects `%`, `..`, `//`, backslash, control characters and non-origin-form URIs; regression tests added |
| W-02 | Medium | `CurlTransport` validated DNS at check time and let cURL resolve again (DNS rebinding), and honoured environment proxies | Fixed: `SsrfGuard::resolveSafeUrl()` returns checked public addresses; `CurlTransport` pins them with `CURLOPT_RESOLVE`, disables proxies and requires HTTPS |
| W-03 | Medium | Header names/values were concatenated without CRLF validation | Fixed: `CurlTransport` rejects invalid header names and CR/LF/NUL values before sending |
| W-04 | Low | HIBP cache exceptions could break admin login instead of failing open | Fixed: `BreachedPasswordChecker` catches cache `Throwable` and still returns the provider answer |
| W-05 | Low | PHP 8.5 deprecated `curl_close()` and emitted a deprecation warning | Fixed: removed the no-op call |

All five are closed with unit tests; details are in `docs/security-review.md`.

### 3.0.1 deep-audit findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| D-01 | Critical | Unauthenticated `block`/`unblock` POST actions in the admin dashboard passed CSRF validation before authentication | Fixed: authentication is required in `index.php` and in `AdminDashboard::blockIp()`/`unblockIp()` |
| D-02 | High | `REQUEST_URI` could produce an external or dot-segment `Location` redirect | Fixed: `safeRedirectPath()` rejects scheme-relative, backslash, control, encoded separator/dot and `..` targets |
| D-03 | High | Command-injection subshell regex could backtrack quadratically on crafted input | Fixed: bounded subshell/backtick/`${IFS}` quantifiers, regression timing test added |
| D-04 | High | GeoIP/crawler checks ran before rate limits; block-mode GeoIP requests could flood the incident journal | Fixed: rate limits run first; journal writes are throttled in every mode |
| D-05 | Medium | `challenge` mode created blocks for bad reputation and suspicious User-Agent findings | Fixed: both return `403 challenge_required` without blocking |
| D-06 | Medium | WebAuthn CBOR recursion, oversized payloads, missing UP flag and weak RSA keys | Fixed: depth/size limits, `UP+AT` required at registration, RSA >= 2048 bits |
| D-07 | Medium | NUL bytes skipped the malware scan entirely | Fixed: NUL bytes are stripped before scanning |
| D-08 | Medium | Nested config accessors silently returned defaults on wrong-typed present values | Fixed: `ConfigurationException` is thrown for wrong types |
| D-09 | Medium | Reputation cache/queue exceptions escaped `lookup()` into the request path | Fixed: `lookup()` catches `Throwable`, logs and returns `null` |
| D-10 | Low | camelCase card keys and `...[truncated]` suffix bypasses in `PayloadRedactor` | Fixed: additional sensitive tokens/substrings and length re-check |
| D-11 | Medium | GeoIP CSV parsing and rule-feed re-verification on every request | Fixed: bounded in-process caches keyed by path/mtime/size; sodium checked at construction |
| D-12 | Low | Non-canonical exact IPv6 range did not match the canonical address | Fixed: exact ranges are canonicalised |
| D-13 | Low | `admin.allowed_ips` accepted catch-all/unspecified addresses | Fixed: those entries raise `ConfigurationException` |

All thirteen are closed with regression tests; verification ran on PHP 8.5.14 (296 tests, 816 assertions,
PHPStan level max 0 errors, coding standard clean). WebAuthn attestation statements remain intentionally
unvalidated as documented in residual risk 15 below.

## Residual risks — read these before deploying

1. **Signature detection is not a WAF.** Obfuscated but syntactically legal payloads still pass;
   2.2 widened the patterns and decode depth, it did not turn the library into a parser. Prepared
   statements and output encoding come first; this library is the layer that notices the noise.
2. **Reputation is advisory.** Below `block_score` nothing blocks, by design — a bad entry in a
   third-party database cannot lock a visitor out.
3. **Fail-open is a trade-off** (ADR-006). During a database outage no new block is recorded, so an
   attack that starts during the outage is not remembered.
4. **AbuseIPDB.ru is verified by contract, not live.** The host did not answer on 2026-11-07; the
   parser, the URL, the `Key:` header and the 401/422/429 handling are covered by fixtures. Re-run
   `tools/live-abuseipdb.php <ip> --provider=ru` once the service is reachable.
5. **Redis failure returns "allowed" for visitor traffic.** Documented; the admin login path uses
   the strict capability and fails closed instead.
6. **Both rate limiters use a weighted two-bucket approximation** with a follow-up read, not an
   exact per-request timestamp log. It removes the full boundary doubling; use Redis for atomic
   multi-worker precision.
7. **`scan_raw_body` reads `php://input` only in web SAPIs** (or when the caller passes the body as the
   fifth `inspect()` argument); `max_body_scan_bytes` truncates long bodies.
8. **TOTP 2FA and the IP allowlist are optional.** The dashboard warns while `admin.allowed_ips` is
   empty and enforces TOTP only when `admin.totp_secret` is configured; set both in production.
9. **Admin authentication is fail-closed.** If the rate limiter, admin lockout store or TOTP replay
   store is unreachable, login is denied and logged. Keep the schema migrated and monitor the 503
   path; visitor traffic keeps the ADR-006 fail-open contract.
10. **Crawler verification performs DNS lookups** when `crawler_verification.enabled` is true; keep
    it off unless you need FCrDNS checks, and size `crawler_verification.cache_ttl` accordingly.
11. **`whitelisted_paths` disables payload/header scanning for those paths.** Keep the list minimal
    and never whitelist paths that accept user input without application-level validation.
12. **The malware scanner is signature-based** (like Wordfence's local signatures it is a layer, not
    a guarantee); review findings manually before removing or rewriting files.
13. **GeoIP country blocking trusts the local CSV database.** Keep the file updated, restricted and
    read-only; a missing or stale file can allow or deny the wrong countries. Unknown countries fail open.
14. **The external rule feed must be signed.** Treat the Ed25519 private key as production key material;
    only the public key belongs in configuration, and the cache file must not be writable by the web user.
15. **WebAuthn attestation is not validated.** Registration must require an authenticated admin action,
    credentials and signature counters must be stored server-side, and origin/RP ID must match the site.
16. **SSRF-pinned transport is direct-only.** `CurlTransport` disables environment proxies; deployments
    requiring an outbound proxy should provide a custom `HttpTransportInterface` with equivalent checks.

## Hardening a deployment

The [production checklist](10-Production-Checklist.md) is the operational version of this page. The
three items that matter most:

- keep `trusted_ips` and `trusted_proxies` minimal, and verify with a forged header;
- keep keys in the environment, never in the tree — and never in the dashboard configuration file;
- put the dashboard behind the web server's own access control, not only behind its password.
