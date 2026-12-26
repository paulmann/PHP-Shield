# Additional protections
**English** · [Русский](16-Additional-Protections.ru.md) · [Deutsch](16-Additional-Protections.de.md) · [Español](16-Additional-Protections.es.md) · [中文](16-Additional-Protections.zh.md) · [हिन्दी](16-Additional-Protections.hi.md)

PHP 8.5.14+ is required. These layers complement the request firewall and are disabled by default unless noted.

## GeoIP country blocking

`GeoIp\CsvCountryResolver` reads a UTF-8 CSV of `CIDR,ISO3166` rows (header allowed; for example a normalized export of MaxMind GeoLite2 Country data) and performs a binary-search lookup for IPv4 and IPv6. Parsed ranges are cached in-process by path, mtime and size, so repeated `ShieldFactory::create()` calls on the same worker do not re-parse the database.

```php
$config['geoip'] = [
    'enabled' => true,
    'database_path' => '/etc/php-shield/geoip.csv',
    'blocked_countries' => ['RU'],
    'allowed_countries' => [], // when non-empty, only these countries pass
];
```

`Shield::inspect()` checks the resolved country after active blocks and before crawler/failed-attempt checks. In `monitor` mode the event is journaled once per window; `challenge` returns `403 challenge_required`; `block` returns `403 country_blocked`. Unknown addresses and countries fail open. The CSV format is deliberately simple and has no network lookup on the request path.

## FCrDNS crawler verification

`crawler_verification.enabled` verifies claimed Googlebot, Bingbot, YandexBot, Baidu, DuckDuckBot, Applebot and social preview crawler User-Agents with forward-confirmed reverse DNS. Results are cached in the reputation cache for `crawler_verification.cache_ttl` seconds. Disabled by default because it adds DNS lookups to the request path.

## Signed external rule feed

`Detection\RuleFeed` consumes an Ed25519-signed JSON envelope:

```json
{
  "payload": "base64url(JSON payload)",
  "signature": "base64url(Ed25519 signature over payload bytes)"
}
```

The decoded payload is `{"rules":[{"name":"custom_rule","pattern":"/regex/i","category":"custom","score":80,"description":"..."}]}`. Names, PCRE patterns, categories, scores (1–100), descriptions and `max_rules` are validated. The request path only reads and verifies `rule_feed.cache_file`; it never performs network I/O. Refresh the cache from cron:

```bash
php tools/rules-feed.php
```

```php
$config['rule_feed'] = [
    'enabled' => true,
    'url' => 'https://rules.example/feed.json',
    'public_key' => getenv('PHP_SHIELD_RULE_FEED_PUBLIC_KEY'),
    'cache_file' => '/var/lib/php-shield/rules.json',
    'max_rules' => 200,
    'timeout' => 2,
];
```

Rule names that collide with built-in rules are ignored. A missing or invalid cache logs an error and leaves built-in rules active (fail open). Verified rules are cached in-process by path, mtime and size; the `sodium` extension is required when `rule_feed.enabled` is true and is checked at construction.

## WebAuthn / passkeys

`Support\WebAuthn` is a server-side verifier for ES256 and RS256 passkeys. It builds creation/authentication options, verifies registration attestation objects (client data, RP ID hash, UP/AT flags, credential ID, COSE key) with CBOR depth and payload-size limits, and verifies assertions including origin, challenge, signature and signature counter.

```php
use Deynekin\PhpShield\Support\WebAuthn;

$challenge = WebAuthn::base64UrlEncode(random_bytes(32));
$options = WebAuthn::authenticationOptions('admin.example.test', $challenge, $credentialIds);

$counter = WebAuthn::verifyAssertion(
    $response['clientDataJSON'],
    $response['authenticatorData'],
    $response['signature'],
    $storedPublicKey,
    $challenge,
    'https://admin.example.test',
    'admin.example.test',
    $storedCounter
);

if ($counter === null) {
    throw new RuntimeException('Passkey authentication failed');
}
```

Attestation statements are not validated at registration; store credentials only after an authenticated admin action. Reject unknown credential IDs and update the stored signature counter after each successful assertion.

## SSRF-pinned outbound transport

`Ip\SsrfGuard` validates scheme (`http`/`https`), ports (80/443), rejects credentials, resolves hostnames and rejects loopback, private, link-local, metadata, multicast and reserved IPv4/IPv6 ranges. `CurlTransport` resolves the destination once and pins the checked public addresses with `CURLOPT_RESOLVE`, disables environment proxies, requires HTTPS, disables redirects, validates header names/values and enables TLS verification.

## Password helpers and breached-password check

`Support\PasswordPolicy` enforces length, character classes, common-password and username checks; `Support\PasswordHasher` prefers Argon2id. `ThreatIntel\BreachedPasswordChecker` performs a Have I Been Pwned k-anonymity range lookup (only the five-character SHA-1 prefix leaves the process). The HIBP check is disabled by default (`admin.reject_breached_passwords`) and fails open on provider or cache errors while still returning the provider answer when available.

## Malware / webshell scanner

`Scanner\MalwareScanner` scans PHP-family files read-only for webshell names, obfuscated `eval`, superglobal execution, upload writes and dangerous `preg_replace /e` patterns; symlinks and files over 2 MB are skipped.

```bash
php tools/malware-scan.php /var/www/app
php tools/malware-scan.php /var/www/app --json --ext=php,phtml --exclude=vendor
```

Exit codes: `0` no findings, `1` findings, `2` usage or invalid path. It is a signature-based layer, not a replacement for file integrity monitoring or incident response.

## Canonical `whitelisted_paths`

Whitelisted paths skip payload and header scanning only for exact or `*` wildcard matches, while rate limits, blocks, GeoIP, crawler verification and reputation still run. Matching is deliberately strict: encoded (`%`), dot-segment (`..`), repeated-slash, backslash, control-character and non-origin-form URIs are never whitelisted and continue to be scanned.
