# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [3.1.0] - 2026-12-26

### Added

- **Localized wiki:** the sixteen wiki pages and the home page are translated into Russian, German, Spanish, Chinese and Hindi, with a language switcher on every page and matching entries in `wiki/wiki.json`.
- **Production trust configuration:** `config/production.php` reads `PHP_SHIELD_TRUSTED_IPS` for addresses that bypass all checks; `trusted_ips` stays empty by default so visitors behind a local reverse proxy are not all seen as `127.0.0.1`.
- **Typed configuration helpers:** `Support\Config::fromFile()` loads configuration files with an array-return check, and `Config::nestedFloat()` accepts fractional values for `ip_reputation.timeout` and `rule_feed.timeout`.
- **Static analysis baseline:** `sonar-project.properties` configures SonarQube for source, tools, examples and integration code; typed class constants and `#[\Override]` annotations are used across the codebase.

### Changed

- **Stricter configuration validation:** unknown `ip_reputation.mode`, non-positive or non-finite `severity_block_multipliers`, invalid `redis.port`/`redis.database`/`redis.password`, invalid rule `enabled` values and `enabled_rules: null` raise `ConfigurationException` instead of silently falling back; integer strings that overflow are rejected.
- **Detection rules:** pattern tables are scored and the highest-scoring match wins; new patterns cover SSRF through decimal, hex, `xip.io` and IPv4-mapped addresses, webshell includes and direct superglobal invocations, generic XXE `SYSTEM` declarations and extra traversal, backup and probe paths; command injection ignores `!=` and prose backticks; invalid PCRE is logged and ignored.
- **Rate limiting:** `limit <= 0` denies every request; sliding-window arithmetic is exact, long database keys are hashed with SHA-256, and the Redis Lua script checks the limit and increments only when allowed.
- **Reputation pipeline:** addresses with no provider opinion are cached for up to an hour so they are not queued repeatedly; IP addresses are canonicalised before cache and queue operations; the worker drains batches until `per_run` is reached, honours `Retry-After` and takes an exclusive lock to prevent overlapping runs.
- **CLI and examples:** tools validate arguments and reject unknown options, `rules-feed.php` refuses to run outside the CLI, `reputation-worker.php` exits with 0 when there is nothing to do and applies `--limit` to one run; examples load configuration through `Config::fromFile()`, read credentials from the environment and fail cleanly on startup errors.
- **Reference adapter:** `integration/abuseipdb-ru` defaults temporary blocks to 3600 seconds, lists only active blocks, truncates oversized incident context as valid JSON, maps the legacy `SEVERITY_INFO` alias to `low` and rolls its integration test back in a transaction.
- **Output and password helpers:** `SecurityHeaders::build()` validates values and merges overrides case-insensitively, and `send()` is a no-op after headers were sent; `PayloadRedactor` caps keys at 100 characters, preserves list shape when truncating and marks unsupported value types; `PasswordPolicy` counts Unicode character classes and finds usernames in UTF-8 input.

### Fixed

- **Monitor mode contract:** failed-attempt escalation in `monitor` mode journals the event without creating a block; an exceeded rate limit in `monitor` mode continues checking the remaining limits; and a suspicious User-Agent no longer skips the extra-header scan.
- **Admin lockout and TOTP races:** `lockAdminLogin()` creates the counter row when it is missing, `claimTotpCounter()` claims the counter in one atomic upsert, and statement failures in the MySQL stores are reported instead of silently ignored.
- **GeoIP resolver:** CSV input accepts a UTF-8 BOM and IPv4-mapped CIDR ranges, overlapping ranges with conflicting countries fail loudly at construction, and resolver exceptions fail open on the request path.
- **Crawler verification:** Googlebot is confirmed only from `googlebot.com` and `google.com`, and transient DNS failures are not cached as spoofed crawlers.
- **WebAuthn verification:** truncated authenticator data and malformed RSA public exponents are rejected, and verification fails closed when OpenSSL is unavailable.
- **Admin dashboard and sessions:** configuration load errors answer 500 without leaking details, responses send `Cache-Control: no-store`, form controls have labels, block IPs are canonicalised, invalid durations fall back to 3600 seconds, and `SameSite=None` requires a secure cookie.
- **Storage and maintenance:** `MysqlBlockStore::cleanup()` and `DatabaseRateLimiter::prune()` return 0 on statement failure, admin block audit records store the effective duration, `tools/db-selftest.php` uses prepared statements for its fixture updates, and temporary blocks with a non-positive duration stay temporary.
- **Malware scanner:** every match per rule is reported (up to 20 per rule), an include-based backdoor signature is added, unreadable directories are skipped instead of aborting the scan, and command-line options are validated.
- **PHP 8.5.14 verification:** the test suite (301 tests, 851 assertions), PHPStan level max and the coding-standard check pass on PHP 8.5.14.

### Security

- **Request body scan bypass closed:** a declared `Content-Length` above `max_body_scan_bytes` no longer skips reading the body; the scan reads and inspects at most the configured limit.
- **IP parsing consistency:** IPv4-mapped IPv6 addresses are canonicalised in CIDR matching, trusted proxies, IP range lists, GeoIP lookups, reputation keys and the admin allowlist; bracketed IPv6 with ports is parsed correctly, and mapped ranges shorter than `/96` are rejected.
- **Outbound HTTP hardening:** `CurlTransport` accepts HTTPS only, caps response bodies at 5 MB while streaming, anchors header-name validation and wraps SSRF resolver failures; the SSRF blocklist adds NAT64, 6to4, Teredo and IPv4-compatible ranges.
- **Provider response validation:** AbuseIPDB responses whose `ipAddress` does not match the requested address are discarded; HIBP range bodies are validated before caching; response header names are matched case-insensitively and `Retry-After` is at least one second.
- **Rule feed validation:** signed feed patterns reject empty or malformed delimiters and nested quantifiers, cache writes are size-checked, and the in-process cache is invalidated after refresh.
- **Hardcoded test key removed:** the WebAuthn round-trip test generates a fresh P-256 key at runtime instead of embedding a private key block.

## [3.0.1] - 2026-12-21

### Fixed

- **Admin dashboard access control:** `logout`, `block` and `unblock` now require an authenticated admin session both in `public/admin/index.php` and inside `AdminDashboard::blockIp()` / `unblockIp()`, closing a CSRF-token-holding unauthenticated action path; the redirect target uses `AdminDashboard::safeRedirectPath()` and rejects scheme-relative, backslash, control-character, percent-encoded separator/dot and dot-segment targets.
- **Command injection ReDoS:** bounded the quantifiers in the subshell, backtick and `${IFS}` patterns; a 64 KB adversarial input is now rejected in milliseconds instead of causing quadratic backtracking.
- **Incident journal flood:** GeoIP and crawler checks run after rate limiting, and journal writes are throttled by `incident_throttle_seconds` in every mode, not only `monitor`.
- **`challenge` mode contract:** bad IP reputation and suspicious User-Agent findings return `403 challenge_required` without creating a block, matching GeoIP/crawler and the documented challenge-mode behaviour.
- **WebAuthn hardening:** CBOR decoding has a depth limit, registration/assertion payload sizes are capped, registration requires the User Present flag (`0x01`), and RSA public keys shorter than 2048 bits are rejected.
- **Malware scanner:** NUL bytes are stripped before scanning instead of skipping the whole content, so NUL-padded webshells cannot bypass signatures.
- **Typed configuration:** `Config::nestedString()`, `nestedInt()` and `nestedBool()` throw `ConfigurationException` for present values of the wrong type instead of silently returning defaults.
- **Reputation fail-open:** `ReputationChecker::lookup()` catches cache/queue `Throwable` failures, logs them, and returns no data instead of throwing on the request path.
- **Payload redaction:** camelCase `creditCard` / `cardNumber` keys are redacted, and values ending in `...[truncated]` are no longer exempt from the length cap.
- **GeoIP and rule feed request-path cost:** `CsvCountryResolver` and `RuleFeed` cache parsed/verified data in-process keyed by path, mtime and size; `RuleFeed` validates the sodium requirement at construction.
- **IP ranges and admin allowlist:** exact non-canonical IPv6 addresses match their canonical equivalent in `IpRangeList`, and `admin.allowed_ips` rejects catch-all CIDRs and bare unspecified addresses (`0.0.0.0/0`, `::/0`, `0.0.0.0`, `::`).
- **PHP 8.5.14 verification:** the suite, PHPStan level max and coding-standard checks were rerun on PHP 8.5.14 (296 tests, 816 assertions); the remaining placeholder PHP references in docs and templates were updated to 8.5.14.

## [3.0.0] - 2026-12-21

### Added

- **Detection parity with iya.ru ThreatDetection and Wordfence-style request rules:** eight new rules — `xxe`, `ssti`, `nosql_injection`, `deserialization`, `webshell`, `header_injection`, `ssrf` and `probe_path` — covering XML external entities, template injection, NoSQL operators, unsafe deserialization, webshell signatures, CRLF header splitting, SSRF/cloud metadata probes and scanner probe paths.
- **Advanced IP blocking and whitelisting:** `blocked_ranges` accepts exact addresses, CIDR, IPv4 wildcard/group ranges (`192.0.2.*`, `192.0.2.[1-100]`) and linear ranges; canonical `whitelisted_paths` skips payload/header scanning only for exact or `*` matches while rate limits, blocks, GeoIP, crawlers and reputation still apply.
- **GeoIP country blocking:** `GeoIp\CsvCountryResolver` (IPv4/IPv6 CIDR,ISO CSV) with `geoip.blocked_countries` / `allowed_countries`; unknown countries fail open and `monitor`/`challenge` modes are honoured.
- **Crawler verification:** `Ip\CrawlerVerifier` performs forward-confirmed reverse DNS for major search/preview crawlers, caches results and journals/blocks spoofed crawler signatures.
- **Signed external rule feed:** `Detection\RuleFeed` + `Detection\DynamicRegexRule` verify Ed25519-signed JSON envelopes, validate PCRE rules and read only `rule_feed.cache_file` on the request path; `tools/rules-feed.php` refreshes the cache.
- **WebAuthn / passkeys:** `Support\WebAuthn` builds registration/authentication options and verifies ES256/RS256 attestations and assertions with challenge, origin, RP ID and signature-counter checks.
- **Login and password hardening:** optional HIBP k-anonymity check (`ThreatIntel\BreachedPasswordChecker`, `admin.reject_breached_passwords`), `Support\PasswordPolicy` and `Support\PasswordHasher` (Argon2id).
- **SSRF protection:** `Ip\SsrfGuard` validates outbound URLs and resolved addresses; `CurlTransport` pins checked public addresses with `CURLOPT_RESOLVE`, disables environment proxies and validates headers.
- **Malware/webshell scanner:** `Scanner\MalwareScanner` and read-only CLI `tools/malware-scan.php`.
- 55 new tests (277 tests total, 752 assertions).

### Changed

- **Breaking:** PHP 8.5.14+ is required (`composer.json` requires `php >= 8.5.14`; CI runs PHP 8.5.14). PHPStan 2.2+; code uses typed class constants, `#[\Override]` and the pipe operator.
- `SecurityMiddleware` validates `blocked_ranges` eagerly and exposes `blockedRanges()`; `ShieldFactory::create()` wires the crawler verifier and `createWithComponents()` accepts a GeoIP resolver.
- `whitelisted_paths` matching is canonical and fails closed on `%`-encoded, dot-segment, repeated-slash, backslash, control-character or non-origin-form URIs.
- `CurlTransport` resolves and pins checked public addresses, rejects non-HTTPS targets, disables environment proxies, validates request header names/values and no longer calls deprecated `curl_close()`.
- New configuration blocks `geoip` and `rule_feed` (both disabled by default) and optional `admin.reject_breached_passwords` (disabled by default).

### Fixed

- **Security:** HIBP cache failures no longer break admin login (fail open on cache errors while still using a valid provider answer); outbound requests are pinned to the checked IP addresses to prevent DNS rebinding; header CRLF injection is rejected before cURL is called.
- **PHP 8.5:** removed the deprecated `curl_close()` call; `str_getcsv()` passes explicit escape parameter; tests are clean of deprecation warnings.
- `IpRangeList::contains()` canonicalises IPv4-mapped IPv6 addresses before matching.

## [2.2.1] - 2026-12-20

### Changed

- The `composer phpstan` script now passes `--memory-limit=1G`, so the level-max analysis also completes on standard 128 MB PHP CLI configurations.

### Fixed

#### Security fixes — external audit V-01…V-14

- **V-01** — forwarded-header incidents now record the resolved client IP together with the raw transport `REMOTE_ADDR` (`context.remote_addr`); malformed X-Forwarded-For hops stop the right-to-left walk instead of being skipped.
- **V-02** — admin login failures and lockout now live server-side in `php_shield_admin_login_attempts` (survives session loss); admin login rate limiting is fail-closed when the limiter backend errors and answers 503 while logging the outage. The session lockout remains as defense in depth.
- **V-03** — TOTP time-steps are single-use. The highest accepted counter is claimed atomically in `php_shield_totp_counters` (session fallback for custom block stores); replayed codes are rejected even in a fresh session, while the next counter is accepted.
- **V-04** — `X-Real-IP` is used only as a fallback when `X-Forwarded-For` is absent; regression tests pin non-proxy and present-XFF cases, and the documentation requires edge proxies to overwrite `X-Real-IP`.
- **V-05** — `PHP_SHIELD_CONFIG` is resolved through `realpath()` and must stay inside the project (or inside the operator-set `PHP_SHIELD_CONFIG_DIR`); rejected overrides fail loudly instead of loading an arbitrary PHP file.
- **V-06** — a non-empty `admin.totp_secret` is validated at construction: it must be proper base32 and decode to at least 16 bytes (RFC 4226), otherwise `ConfigurationException` is thrown instead of silently denying every login.
- **V-07** — candidate decoding now has a total-bytes budget of four times the input alongside the 24-step cap; identical/NUL-only variants are not re-enqueued, bounding CPU work on pathological multi-encoded payloads.
- **V-08** — decision `findings` no longer expose matched rule names by default: callers receive `security_policy_violation`, while the detailed names stay in the incident journal. Set the new `expose_findings` option to `true` to restore the old response shape.
- **V-09** — the `CASE WHEN … THEN` SQL pattern uses a tempered possessive bounded gap, removing the backtracking path on long unterminated input; a long-tail regression test pins it.
- **V-10** — a declared `Content-Length` greater than `max_body_scan_bytes` skips the `php://input` read entirely; unknown or within-limit lengths keep the existing bounded scan.
- **V-11** — `IpResolver::normalize()` canonicalizes addresses via `inet_ntop(inet_pton())` and maps IPv4-mapped IPv6 (`::ffff:1.2.3.4`) to plain IPv4 (`1.2.3.4`), so both forms share one block/incident key. Migration note for existing rows is in `migrations/schema.sql`.
- **V-12** — the MySQL rate limiter now uses weighted two-bucket sliding windows (one row per key/window bucket) and Redis updates the window hash and TTL atomically in one Lua script, removing the boundary burst and the `INCR`/`EXPIRE` race. Both keep their fail-open `allow()` and fail-closed `allowStrict()` paths.
- **V-13** — the reputation worker now requires explicit non-empty `DB_HOST`, `DB_USER`, `DB_PASS` and `DB_NAME`; the `root`/empty-password/host/database fallbacks are gone and missing variables exit with code 2 before connecting.
- **V-14** — `trusted_ips` is validated at construction: invalid entries, bare `0.0.0.0`/`::` and catch-all `/0` ranges now raise `ConfigurationException` instead of silently bypassing every check.

## [2.2.0] - 2026-12-20

### Added

- README in six languages — English, Russian, German, Spanish, Chinese and Hindi — with a language switcher on every file.
- A wiki under `wiki/`: sixteen pages covering configuration, detection, reputation, storage, rate limiting, the dashboard, reverse proxies, deployment, troubleshooting and the upgrade path. Built and published with `ghagent wiki`.
- Repository hygiene: `.gitattributes`, `.editorconfig`, issue forms, a pull-request template, `CODEOWNERS`, Dependabot, `SUPPORT.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`.
- A social preview rendered by `ghagent assets` (`assets/social-preview.png` and `.svg`).
- A request-flow diagram in Mermaid, translated into all six README files and repeated on the wiki home and architecture pages.
- **Detection hardening:** the six rules now cover SQL comment/versioned-comment obfuscation, time-based probes (`SLEEP`, `BENCHMARK`, `WAITFOR`), `CHAR()`/`CONCAT()`/hex, `on*` handlers, `data:`/`srcdoc`, newline/subshell/`${IFS}`/Windows-shell commands, encoded traversal, and `data://`/`expect://`/`phar://`/`zip://` wrappers; 15 adversarial regression cases added.
- **Payload scanning:** parameter names, up to three decode passes (URL, `stripslashes`, HTML entities, NUL stripping), raw body/JSON (`scan_raw_body`, `max_body_scan_bytes`) and extra headers (`scan_headers`) are scanned.
- **Admin hardening:** IP login throttle (`admin.login_limit` / `admin.login_window`), login CSRF validation, CSRF rotation after state changes, an `admin_*` audit log shown in the dashboard, optional TOTP 2FA (`admin.totp_secret`, `Support\Totp`), strict session mode, and required `DB_HOST`/`DB_USER`/`DB_PASS`/`DB_NAME` environment variables.
- `config/production.php` preset: `block`, `auto_migrate = false`, secure cookies, and environment-driven admin/proxy settings; the dashboard warns while `admin.allowed_ips` is empty.
- **Fixed-window MySQL rate limiter** on `php_shield_rate_counters` (one atomic row per key and window; the legacy `php_shield_rate_limit` is no longer written); `migrations/schema.sql` and `tools/db-selftest.php` updated.
- `ip_reputation.max_queue` cap for the reputation queue; `incident_throttle_seconds` journal throttle; token-aware `PayloadRedactor` (array cap, idempotent truncation) applied centrally.
- `trusted_proxies` validation rejects invalid CIDRs and catch-all ranges; `admin.allowed_ips` entries are validated eagerly.

### Changed

- `challenge` mode now honours `challenge_threshold` for findings below `block_threshold`.
- Monitor/flag incidents are journaled at most once per `incident_throttle_seconds` per address.
- Temporary blocks with non-positive duration never become permanent: `blockIp()` ignores them, the dashboard and store default to 3600 s.
- `docs/wiki.md` is now a map of the documentation instead of a second copy of it; the wiki is the single long-form source.
- Vulnerability reports go through GitHub private reporting; the personal e-mail address was removed from `SECURITY.md` and `CONTRIBUTING.md`.
- `AGENTS.md` points at the wiki and the shared rule map instead of repeating the reference tables.

### Security

- Closed detection bypasses: SQL comment/versioned-comment and time-based payloads, `CHAR()`/`CONCAT()`/hex, modern XSS handlers and URIs, shell separators/subshells/`${IFS}`, encoded path traversal, stream wrappers, and additional scanner signatures.
- Closed double-encoding and HTML-entity bypasses; parameter names, raw body/JSON and extra request headers are now scanned, with `PayloadRedactor` redacting sensitive snippets and context.
- Fixed admin CSRF: login now validates the token and the token rotates after block/unblock; the redirect target is sanitized and strict session mode is enabled.
- Removed the `root`/empty-password database fallback from the admin dashboard; login is throttled by IP, admin actions are journaled and optional TOTP 2FA is enforced when configured.
- `trusted_proxies` now rejects catch-all (`0.0.0.0/0`, `::/0`) and invalid ranges; `admin.allowed_ips` fails loudly on invalid entries.
- Bounded journal and queue growth (`incident_throttle_seconds`, `ip_reputation.max_queue`, `PayloadRedactor` array cap).
- Replaced the row-per-request database rate limiter with an atomic fixed-window counter table.
- A temporary block with duration `0` or `null` can no longer become permanent.

## [2.1.0] - 2026-11-08

### Added

- **Admin IP allowlist** (`admin.allowed_ips`, **off by default**): an empty list keeps the panel open
  (password still required), a filled one answers `403` to every other address before the dashboard
  touches the database. IPv4/IPv6 CIDR, a bare address means `/32`, a comma-separated string is
  accepted for environment-driven config, and the client address is resolved through `trusted_proxies`
  so a spoofed `X-Forwarded-For` cannot enter the list. New `Admin\AdminAccess` (also usable from the
  CLI) and 7 tests.
- **Asynchronous reputation by default.** The request path no longer calls AbuseIPDB: a known address
  is answered from the cache, an unknown one is queued (`php_shield_reputation_queue`) and the worker
  fills the cache out of band. `ip_reputation.mode` switches back to `sync` at any time.
- `tools/reputation-worker.php` — cron entry point with `--status`, `--ip=<address>` and `--limit=N`.
- `ThreatIntel\ReputationQueueInterface` with `MysqlReputationQueue` and `ArrayReputationQueue`,
  `ThreatIntel\ReputationWorker` with `per_run` quota guard and `retry_after` backoff,
  `ReputationChecker::fetchOrThrow()` for the worker and `queueSize()` for monitoring.
- `ShieldFactory::createReputationWorker()`; `ip_reputation.queue_batch` / `per_run` / `retry_after`.
- New table `php_shield_reputation_queue`; `migrations/schema.sql` updated.
- Tests: 134 (queue deduplication, drain, backoff, quota budget, async request path, sync switch);
  the database self-test now covers the queue against real MySQL (28 checks).
- ADR-010 documenting the async decision and the alternatives that were rejected.

### Changed

- `ReputationChecker::lookup()` is cache-only in async mode; the network call moved to `fetch()` /
  `fetchOrThrow()`. Manual construction stays synchronous, `ShieldFactory` enables async from config.
- The worker keeps a failed address queued instead of dropping it, so a provider outage retries later.

## [2.0.0] - 2026-11-07

The rebranded release: the project formerly shipped as *SecurityMiddleware* is now **PHP Shield**.

### Added

- **IP reputation via AbuseIPDB** — one client for both communities, because abuseipdb.com and abuseipdb.ru share the API v2 contract: `ThreatIntel\AbuseIpDbProvider` with `com()` / `ru()` constructors, `ReputationChecker` with provider fallback, shared cache, quota window and circuit breaker, `IpReputation` value object.
- `Middleware\Shield` — the decision entry point. `inspect()` returns a decision array (`blocked`, `status`, `reason`, `detail`, `score`, `findings`); `isRequestAllowed()` remains as a boolean facade.
- Severity-based block lifetimes (`severity_block_multipliers`): low 30 min, medium 1 h, high 4 h, critical 12 h.
- Failed-attempt counters with escalation (`max_failed_attempts`, default 25) and `Storage\FailedAttemptStoreInterface`.
- Retention cleanup (`SecurityMiddleware::cleanup()`, `Storage\MaintenanceStoreInterface`) and richer statistics (by type, top addresses).
- `Support\Config` — typed, validating configuration access; unknown mode or rule names now fail loudly.
- `Support\SecurityHeaders::build()` for testing header sets without emitting them.
- Anti-CSRF tokens, login lockout, session regeneration and cookie hardening in the admin dashboard; the configuration dump is masked.
- `tools/db-selftest.php` (real MySQL integration test) and `tools/live-abuseipdb.php` (live reputation check).
- `integration/abuseipdb-ru/` — reference adapter that replaces the hand-written middleware of the AbuseIPDB.RU platform with this package, plus its end-to-end test (verified: site smoke 7/7, adapter 15/15).
- `SECURITY.md`, `docs/security-review.md`.

### Changed

- `ShieldFactory::create()` returns `Shield`; `createWithComponents()` needs no MySQL at all.
- `SecurityMiddleware` now owns state only: blocks, incident journal, counters, cleanup, statistics.
- Default `mode` is `monitor`; default `trusted_ips` is loopback only (an allowlist entry bypasses every check).
- Default `rate_limit_block_duration` is 300 s, so a burst cannot lock out a shared address for an hour.
- Detection values are also scanned after URL decoding, `stripslashes` and NUL removal; `REQUEST_URI` is scanned.
- Block expiries are computed by the database (`NOW()`, `DATE_ADD`), removing a PHP/MySQL time-zone dependency.
- CI matrix extended to PHP 8.5.14; the coding-standard step is mandatory again.
- `ext-curl` documented as the transport for reputation lookups.
- **Breaking:** `BlockStoreInterface::block()` takes a `$severity` argument; `countIncidents()` and `getRecentIncidents()` are required.
- **Breaking:** `SecurityMiddleware::isRequestAllowed()` moved to `Shield`.
- **Breaking:** the `composer.json` package name is `paulmann/php-shield`.

### Fixed

- **Client IP spoofing**: `X-Forwarded-For` was read from the left, so a client behind a trusted proxy could pick its own address and, matching a `trusted_ips` entry, bypass the whole shield. The chain is now read right to left.
- **Fatal error on binary payloads**: `json_encode(..., JSON_THROW_ON_ERROR)` in incident logging turned one invalid UTF-8 byte into a `JsonException` during threat handling. Invalid bytes are now substituted.
- **Unchecked `mysqli_result`**: `DatabaseRateLimiter` called `fetch_assoc()` on `false`, a fatal error whenever the statement failed.
- **Interactive SQL injection surface in the dashboard**: configuration (including password hash and Redis password) was rendered in full; it is now redacted.
- **CSRF**: block/unblock/logout accepted cross-site POSTs.
- **PHPStan level max did not pass** (50 errors); the CI job is green now and analyses `src/Admin` again.
- **`composer cs-check` always failed** — the config used a risky fixer without `setRiskyAllowed(true)`.
- **Schema drift**: `migrations/schema.sql` disagreed with the runtime DDL (`INT` vs `BIGINT UNSIGNED`, `VARCHAR(50)` vs `64`, index names).
- Command-injection backticks matched any `` `text` `` in prose; they now require a command name.

## [1.1.0] - 2026-11-07

### Added

- `RedisRateLimiter`, `ShieldFactory`, `RuleFactory`, exception hierarchy.
- Unit tests for CIDR, IP resolver, detection rules, redaction and the rule registry.
- GitHub Actions CI (PHP 8.1–8.4, PHPUnit, PHPStan), `phpstan.neon` at level max.
- Admin dashboard statistics and manual block form, `AGENTS.md`.

### Changed

- `BlockStoreInterface` includes `getStats()`; `MysqlBlockStore` gained richer statistics.
- `CidrMatcher` rewritten on a single binary comparison for IPv4 and IPv6.
- `IpResolver` normalises IPv6 zone identifiers.

## [1.0.0] - 2026-11-07

### Added

- Initial modular release: detection rules, score-based blocking, modes, safe IP resolution, admin dashboard, payload redaction.

[Unreleased]: https://github.com/paulmann/PHP-Shield/compare/v3.1.0...HEAD
[3.1.0]: https://github.com/paulmann/PHP-Shield/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/paulmann/PHP-Shield/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/paulmann/PHP-Shield/compare/v2.2.1...v3.0.0
[2.2.1]: https://github.com/paulmann/PHP-Shield/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/paulmann/PHP-Shield/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/paulmann/PHP-Shield/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/paulmann/PHP-Shield/releases/tag/v2.0.0
[1.1.0]: https://github.com/paulmann/PHP-Shield/releases
[1.0.0]: https://github.com/paulmann/PHP-Shield/releases
