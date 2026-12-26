# Rate limiting
**English** · [Русский](07-Rate-Limiting.ru.md) · [Deutsch](07-Rate-Limiting.de.md) · [Español](07-Rate-Limiting.es.md) · [中文](07-Rate-Limiting.zh.md) · [हिन्दी](07-Rate-Limiting.hi.md)

A rate limit answers a different question than detection: not "is this payload hostile?" but "is this
address behaving like a machine?". Both limiters implement `RateLimiting\RateLimiterInterface`, so an
existing limiter can be plugged in.

## Defaults

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Each window is checked per address **and** per endpoint, so a project that passes a specific endpoint
name to `inspect()` gets separate budgets for `/login` and `/api/search`.

## The two backends

| Backend | Mechanism | Strength | Weakness |
|---|---|---|---|
| `DatabaseRateLimiter` | weighted two-bucket sliding window on `php_shield_rate_counters`: one atomic `INSERT ... ON DUPLICATE KEY UPDATE` row per key and window bucket; the previous bucket is weighted by the time left in the current window | no extra service, survives restarts, avoids the fixed-window boundary burst; one row per key per window | the read after the increment can lag a concurrent request and the weighting is an approximation, not an exact timestamp log |
| `RedisRateLimiter` | one atomic Lua script updates a hash per limiter key (`w` window start, `c` current hits, `p` previous hits) and its TTL; the previous bucket is weighted by `SlidingWindowCounter` | atomic, fast, same sliding-window semantics as MySQL, old string-format keys are discarded safely | one more service; frontend failures still fail open if Redis is unreachable |

Choose the database limiter for low and medium traffic and a single web node. Move to Redis as soon as
two PHP workers can accept requests at the same moment and precision matters — which is most
production sites. The database counters are keyed by a hash when a key exceeds 191 bytes, and one row
is kept per key per window bucket instead of one row per request. At a window boundary the previous
bucket's count is weighted by the remaining fraction of the window, so a caller cannot get a second
full allowance by straddling the boundary.

```php
$config['rate_limiter'] = 'redis';
$config['redis'] = ['host' => '127.0.0.1', 'port' => 6379, 'prefix' => 'phpshield:rl:'];
```

## What a broken limit does

- `block` mode: the address is blocked for `rate_limit_block_duration` (300 s) and the request gets
  `429 rate_limited`;
- `challenge` mode: the same block and `429`;
- `monitor` mode: the event is journaled, the request proceeds.

The short window is intentional. A shared address behind carrier-grade NAT can produce a legitimate
burst; locking an office out for an hour because one phone retried is a worse failure than letting the
burst through.

## Maintenance

The database limiter leaves rows behind. Prune them on a schedule:

```php
$limiter->prune();
```

or in SQL:

```sql
DELETE FROM php_shield_rate_counters WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
```

The Redis limiter needs no maintenance: entries expire on their own.

## Fail-open visitors, fail-closed admin login

`allow()` is the visitor-facing contract: on a storage error the built-in limiters log the problem
and return true. `allowStrict()` (from `StrictRateLimiterInterface`) lets the backend error surface;
`AdminDashboard` uses it for the login throttle, logs the outage and refuses the login, and
`public/admin/index.php` answers 503. Custom limiters that only implement `RateLimiterInterface`
still work; throwing from `allow()` is also caught and treated as fail-closed on the admin path.

## Tuning notes

| Symptom | Likely cause | What to change |
|---|---|---|
| Legitimate pages get `429` | the per-minute limit is below the page's own asset/subrequest count | raise `minute.limit` or exclude static routes from `inspect()` |
| A single client floods and the counter barely moves | the address is a proxy for many users | put the proxy in `trusted_proxies`, so the client address is used |
| The limit never triggers | `rate_limiter` is `database` and the table is missing (`auto_migrate` off, schema not applied) | apply `../migrations/schema.sql` |
| Counters reset on deploy | the Redis prefix changed, or Redis was flushed | keep `redis.prefix` stable |
