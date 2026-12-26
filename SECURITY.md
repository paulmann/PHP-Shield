# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 3.1.0+ | yes (PHP 8.5.14+) |
| 2.2.1 | security fixes until the next major; upgrade to 3.0.0 when PHP 8.5.14 is available |
| 2.0 – 2.2.0 | upgrade recommended (security fixes in 2.2.1) |
| 1.x | no (upgrade guide: `docs/wiki.md` → *Upgrading from SecurityMiddleware 1.x*) |

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

- **Private report:** <https://github.com/paulmann/PHP-Shield/security/advisories/new>. If GitHub is unavailable to you, open a minimal issue asking for a private channel — without the details.
- Include: affected version, a reproduction (request payload or config), the observed and the
  expected behaviour, and whether the issue is remotely exploitable.
- You will get an initial answer within three working days.

Please give us a reasonable window to ship a fix before publishing details. Credit is given in
`CHANGELOG.md` unless you prefer to stay anonymous.

## Scope

In scope:

- bypass of detection, rate limiting or IP blocking;
- client IP spoofing through forwarded headers;
- authenticated or unauthenticated access to the admin dashboard, CSRF, session handling;
- injection in the storage layer or in the admin output;
- admin authentication bypass, brute force, CSRF, session handling or audit-log gaps;
- credential or payload leakage into logs, the dashboard or error output;
- denial of service caused by the library itself on a normal request path
  (including unbounded journal, queue or rate-limiter growth).

Out of scope:

- findings that require the attacker to edit configuration files or the database;
- detection misses for obfuscated payloads that remain syntactically valid — signature detection is
  a layer, not a guarantee (see `docs/security-review.md`, *Residual risks*);
- behaviour of third-party services (AbuseIPDB.com, AbuseIPDB.ru) outside the library's own contract;
- reports produced by an automated scanner without a reproduction.

## What the library promises

- Trusted addresses are never blocked and never counted.
- A single detection never produces a permanent ban; high-confidence signatures may cause a temporary block, while permanent blocks are an operator action.
- Infrastructure failures (database, Redis, reputation API) never block a visitor on the request
  path; they are logged. Admin authentication is the deliberate fail-closed exception: an
  unavailable login limiter or server-side lockout store denies the login and is logged.
- Secrets are never written to logs or rendered by the dashboard; incident context is redacted.
- GeoIP and crawler verification fail open on unknown data; the signed rule feed verifies its cache before use and never uses the network on the request path.
- Admin login is throttled by IP and by a server-side failure counter that survives session loss
  (the session lockout remains as defense in depth), CSRF tokens rotate after state changes,
  admin actions are journaled, and optional TOTP 2FA is enforced when configured. Accepted TOTP
  time-steps are single-use; malformed or shorter-than-128-bit secrets are rejected at startup.
- Forwarded headers are honoured only from configured trusted proxies; malformed hops stop the
  right-to-left walk. Incidents keep both the resolved client IP and the raw `REMOTE_ADDR`.
- Detector rule names are not returned to callers by default (`expose_findings = false`) but are
  retained in the incident journal.
- The admin dashboard and worker require explicit non-empty `DB_HOST`, `DB_USER`, `DB_PASS` and
  `DB_NAME`; there is no `root`/empty-password/host/database fallback.
