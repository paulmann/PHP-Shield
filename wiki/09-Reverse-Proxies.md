# Reverse proxies and client IP
**English** · [Русский](09-Reverse-Proxies.ru.md) · [Deutsch](09-Reverse-Proxies.de.md) · [Español](09-Reverse-Proxies.es.md) · [中文](09-Reverse-Proxies.zh.md) · [हिन्दी](09-Reverse-Proxies.hi.md)

Every decision — blocks, counters, rate limits, reputation — is keyed by the client address. Getting
that address wrong does not merely produce bad statistics: it produces a bypass.

## The rule

`X-Forwarded-For` is honoured **only** when `REMOTE_ADDR` is listed in `trusted_proxies`, and the chain
is read **from right to left**, skipping trusted hops. An entry is accepted only when every hop to
its right is a trusted proxy; a malformed or empty hop stops the walk and falls back to
`REMOTE_ADDR`:

```text
X-Forwarded-For: 1.2.3.4, 203.0.113.9      (1.2.3.4 was supplied by the client, 203.0.113.9 appended by nginx)
REMOTE_ADDR:     10.0.0.5                  (trusted proxy)
→ client = 203.0.113.9
```

Reading the left-most entry — the intuitive reading — hands the client control of its own identity. If
that forged address happens to match a `trusted_ips` entry, the whole shield is bypassed. This was a
real defect in 1.x, fixed in 2.0.0 and pinned by `IpResolverTest`.

`X-Real-IP` is used only from a trusted proxy **and only when `X-Forwarded-For` is absent**. Prefer the
full `X-Forwarded-For` chain; configure the edge proxy to overwrite (not append or pass through)
`X-Real-IP`. The standard append model for `X-Forwarded-For` is handled by the right-to-left walk.

## Configuration

```php
$config['trusted_proxies'] = [
    '10.0.0.5',          // nginx on the same host
    '172.16.0.0/12',     // the load balancer network
];
```

Keep the list exact. A `/8` that covers more than your proxies is the same bug in a different shape.
Invalid ranges and catch-all ranges (`0.0.0.0/0`, `::/0`) are rejected with
`ConfigurationException` instead of silently accepting every peer as a trusted proxy.

## Recipes

**nginx on the same host:**

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```php
$config['trusted_proxies'] = ['127.0.0.1', '::1'];
```

**Cloudflare:** the client address is in `CF-Connecting-IP`, which the library does not read (it is
another header a client could try to set). Either restrict origin access to Cloudflare ranges and let
`X-Forwarded-For` carry the address, or read `CF-Connecting-IP` yourself and pass your own
`$server['REMOTE_ADDR']` into `inspect()`. Cloudflare publishes its current ranges at
<https://www.cloudflare.com/ips/> — copy the list from there rather than hard-coding an old snapshot.

**AWS ALB / NLB:** put the load-balancer subnet CIDRs into `trusted_proxies`; the current AWS ranges
are published as JSON at <https://ip-ranges.amazonaws.com/ip-ranges.json> (filter by `region` and
`service: "ELB"` / `"AMAZON"`). Verify the list after AWS announces range changes.

**Two proxies in a row** (CDN → nginx → PHP): the chain is `client, cdn-edge`; reading right to left
and skipping trusted hops lands on the CDN edge address unless the edge is also in `trusted_proxies`.
List both hops.

## IPv6

`IpResolver` normalises IPv6 via `inet_ntop(inet_pton())`, including zone identifiers
(`fe80::1%eth0`) and compressed forms, so `2001:db8::1` and `2001:0db8:0000::1` are the same
address. IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is stored as plain IPv4 `1.2.3.4`, so both spellings
share one block/incident key. CIDR matching in `Ip\CidrMatcher` uses a single binary comparison for
both families.

## Verifying your setup

Log what the shield decided, not what you assume:

```php
error_log(json_encode([
    'remote' => $_SERVER['REMOTE_ADDR'] ?? null,
    'forwarded' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
    'client' => $decision['detail'],
]));
```

Then send a request with a forged left-most entry:

```bash
curl -H 'X-Forwarded-For: 127.0.0.1' https://example.test/
```

If the answer shows `127.0.0.1` as the client, stop and fix `trusted_proxies` before enabling `block`
mode: every other protection is downstream of this one.

Every threat/rate-limit incident context now also carries `client_ip` (resolved) and `remote_addr`
(raw `REMOTE_ADDR`) so a mismatch is visible in the journal even when there is no error. Check both
when you change proxy topology.
