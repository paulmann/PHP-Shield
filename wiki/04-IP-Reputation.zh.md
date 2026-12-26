# IP 信誉：AbuseIPDB.com 与 AbuseIPDB.ru
[English](04-IP-Reputation.md) · [Русский](04-IP-Reputation.ru.md) · [Deutsch](04-IP-Reputation.de.md) · [Español](04-IP-Reputation.es.md) · **中文** · [हिन्दी](04-IP-Reputation.hi.md)

这两个服务遵循相同的 API v2 约定——`/check`、`Key:` 请求头、相同的响应封装——因此
本库只提供一个客户端 `ThreatIntel\AbuseIpDbProvider`，由 base URL 参数化，而
`ReputationChecker` 会按顺序尝试已配置的提供商。

## 默认异步

信誉层永远不会停留在请求路径上。`Shield::inspect()` 读取缓存，未命中时向
`php_shield_reputation_queue` 写入一行；答复由通过 cron 运行的 worker 获取。只有低流量端点、
测试和 CLI 工具才切换到 `'mode' => 'sync'`。

| 模式 | 请求路径 | 判定生效时机 |
|---|---|---|
| `async`（默认） | 读取缓存 + 最多执行一条 `INSERT` | 从 worker 存入答复之后的下一个请求起 |
| `sync` | 一次 HTTP 调用，受 `timeout` 限制 | 立即生效 |

```bash
# every minute
* * * * * php /path/to/PHP-Shield/tools/reputation-worker.php >> /var/log/php-shield-reputation.log 2>&1

php tools/reputation-worker.php --status       # queue size, providers, mode
php tools/reputation-worker.php --ip=8.8.8.8   # one address now (debugging)
```

worker 会输出一行，适合写入日志：

```
processed=2 fetched=2 empty=0 failed=0 skipped=0 queued=0
```

值得了解的后果：

- 新地址的首次访问从不会被延迟，也从不会*因为* AbuseIPDB 而被阻断——分数会在后续
  请求中确认或解除；
- `per_run` 限制每次 worker 运行的调用次数，因此每日配额是被逐渐消耗的；
- 查询失败的地址会带着 `retry_after` 退避继续留在队列中，而不是被丢弃；
- 如果 worker 没有运行，也不会出问题：防护继续依靠本地规则工作，队列会增长到
  `max_queue`（默认 10 000）为止——超过后新地址会被丢弃，而不是让队列无限增长。

## 配置

```php
$config['ip_reputation'] = [
    'enabled' => true,
    'mode' => 'async', // async (default) | sync
    'block_score' => 75,
    'flag_score' => 25,
    'cache_ttl' => 86400,
    'max_age_days' => 90,
    'timeout' => 2,        // sync mode only
    'queue_batch' => 50,   // addresses claimed per worker run
    'per_run' => 100,      // lookups per worker run (quota guard)
    'max_queue' => 10000,  // hard cap on the waiting queue; 0 = unlimited
    'retry_after' => 300,  // retry delay after a failed lookup
    'circuit_breaker' => ['failures' => 5, 'cooldown' => 120],
    'providers' => [
        ['name' => 'abuseipdb.com', 'base_url' => 'https://api.abuseipdb.com/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_API_KEY'],
        ['name' => 'abuseipdb.ru',  'base_url' => 'https://abuseipdb.ru/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_RU_API_KEY'],
    ],
];
```

`api_key` 保持为 `null`；密钥从 `api_key_env` 指定的环境变量读取。永远不要提交密钥，
也不要把密钥写入管理后台的配置文件。

## 分数如何变成决策

| `abuseConfidenceScore` | 结果 |
|---|---|
| `>= block_score` 且不在白名单中 | 记录事件 + 封禁（严重级别 `high`，90 及以上为 `critical`）+ `403 ip_reputation` |
| `>= flag_score` | 每 10 分钟记录一次 `ip_reputation_flag` 事件，请求放行 |
| 低于 `flag_score` | 忽略 |
| `isWhitelisted = true` | 始终忽略 |

在 `monitor` 模式下，高分只会被记录，请求仍然通过。

## 运行保证

- **缓存优先。** 命中不消耗网络，并通过 `php_shield_ip_reputation` 共享。
- **`async` 模式下请求路径从不调用 API**：它把地址放入队列后继续处理。
- **失败时退避。** 无法得到答复的查询会带着 `retry_after` 秒继续留在队列中，因此故障
  不会让 worker 空转或耗尽配额。
- **从不查询私有地址。** 环回、RFC 1918、CGNAT 和链路本地范围都会被跳过：本地地址没有
  公网信誉。
- **提供商回退。** 失败的提供商会把问题交给下一个；答复会在 `findings` 中以
  `ip_reputation:<provider>` 记录是哪个提供商给出的。
- **配额纪律。** `429` 会根据 `Retry-After` 或 `X-RateLimit-Reset` 开启一个时间窗口，
  进程内不会重试任何请求：后续每次查询都会等待，而不是消耗剩余配额。
- **熔断器。** 连续出现 `circuit_breaker.failures` 次错误后，该提供商会被跳过
  `cooldown` 秒，然后再次尝试。
- **队列上限。** `max_queue` 限制等待队列的大小，因此轮换源地址无法在两次 worker 运行
  之间让数据表无限增长。
- **失败开放。** 超时、5xx 或密钥被拒绝永远不会阻断访客——防护会继续使用本地规则，
  并记录这次故障。

## 测试集成

```bash
export ABUSEIPDB_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8

export ABUSEIPDB_RU_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/live-abuseipdb.php` 会输出原始答复、解析后的 `IpReputation`，以及已配置的阈值
是否会触发封禁。它只发出一次请求：配额不是免费的。

## 当信誉“不封禁”时

按顺序检查这个列表——每一项都曾在实际中出现过：

1. `ip_reputation.enabled` 为 `false`；
2. `mode` 为 `monitor`（信誉只会记录，永不封禁）；
3. 密钥缺失、为空或被拒绝——日志中会显示提供商错误；
4. 分数低于 `block_score`——`flag_score` 只会记录；
5. 地址被提供商加入白名单（`isWhitelisted = true`）；
6. 故障后熔断器处于打开状态——等待 `cooldown`；
7. 地址是私有或保留地址，因此从未被查询。

## 成本控制

| 调节项 | 效果 |
|---|---|
| `cache_ttl` | 86 400 秒意味着每个地址每天只查询一次 |
| `block_score` / `flag_score` | 更高的 `flag_score` 意味着更少的日志条目，查询次数不变 |
| `max_age_days` | 更大的窗口返回更多历史，而不是更多请求 |
| `timeout` | 2 秒已经足够；更长的超时只会在提供商故障时拖慢请求路径 |

AbuseIPDB 的配额按账户计算；按地址缓存是唯一真正的保护，而它默认已开启。
