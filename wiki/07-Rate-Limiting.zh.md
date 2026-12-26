# 速率限制
[English](07-Rate-Limiting.md) · [Русский](07-Rate-Limiting.ru.md) · [Deutsch](07-Rate-Limiting.de.md) · [Español](07-Rate-Limiting.es.md) · **中文** · [हिन्दी](07-Rate-Limiting.hi.md)

速率限制回答的是与检测不同的问题：不是“这个载荷是否有害？”，而是“这个地址的行为像不像
机器？”。两个限制器都实现了 `RateLimiting\RateLimiterInterface`，因此可以接入已有的
限制器。

## 默认值

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

每个窗口按地址**和**端点分别检查，因此把特定端点名称传给 `inspect()` 的项目会为 `/login`
和 `/api/search` 获得各自独立的配额。

## 两种后端

| 后端 | 机制 | 优点 | 缺点 |
|---|---|---|---|
| `DatabaseRateLimiter` | 在 `php_shield_rate_counters` 上使用加权双桶滑动窗口：每个键和窗口桶一行，通过一次原子 `INSERT ... ON DUPLICATE KEY UPDATE` 更新；上一个桶按当前窗口剩余时间加权 | 不需要额外服务，重启后仍然保留，避免固定窗口边界的突发；每个键每个窗口一行 | 递增后的读取可能滞后于并发请求，而且加权只是近似值，不是精确的时间戳日志 |
| `RedisRateLimiter` | 一个原子 Lua 脚本更新每个限制器键的哈希（`w` 窗口起点、`c` 当前命中数、`p` 上一桶命中数）及其 TTL；上一个桶由 `SlidingWindowCounter` 加权 | 原子、快速，与 MySQL 具有相同的滑动窗口语义，旧的字符串格式键会被安全丢弃 | 多一个服务；如果 Redis 不可达，访客路径仍然失败开放 |

低到中等流量且只有单个 Web 节点时选择数据库限制器。一旦有两个 PHP worker 可能同时接收
请求并且精度很重要——大多数生产站点都是如此——就应迁移到 Redis。当键超过 191 字节时，
数据库计数器会使用哈希作为键，并且每个键每个窗口桶只保留一行，而不是每个请求一行。在
窗口边界，上一个桶的计数会按窗口剩余时间比例加权，因此调用方无法通过跨越边界获得第二份
完整配额。

```php
$config['rate_limiter'] = 'redis';
$config['redis'] = ['host' => '127.0.0.1', 'port' => 6379, 'prefix' => 'phpshield:rl:'];
```

## 超出限制时会发生什么

- `block` 模式：该地址被封禁 `rate_limit_block_duration`（300 秒），请求得到
  `429 rate_limited`；
- `challenge` 模式：同样封禁并返回 `429`；
- `monitor` 模式：事件被记录，请求继续。

短窗口是有意为之。运营商级 NAT 后面的共享地址可能产生合法的突发流量；因为一部手机重试
就把整个办公室锁在外面一小时，比让突发流量通过是更严重的故障。

## 维护

数据库限制器会留下旧行。请按计划清理：

```php
$limiter->prune();
```

或者在 SQL 中：

```sql
DELETE FROM php_shield_rate_counters WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
```

Redis 限制器不需要维护：条目会自行过期。

## 访客失败开放，管理员登录失败关闭

`allow()` 是面向访客的约定：存储出错时，内置限制器会记录问题并返回 true。
`allowStrict()`（来自 `StrictRateLimiterInterface`）则让后端错误暴露出来；
`AdminDashboard` 在登录限流中使用它，记录故障并拒绝登录，而 `public/admin/index.php`
返回 503。只实现 `RateLimiterInterface` 的自定义限制器仍然可用；在管理后台路径上，
`allow()` 抛出的异常同样会被捕获并按失败关闭处理。

## 调整提示

| 症状 | 可能原因 | 更改内容 |
|---|---|---|
| 合法页面收到 `429` | 每分钟限制低于页面自身的资源/子请求数量 | 提高 `minute.limit`，或把静态路由排除在 `inspect()` 之外 |
| 单个客户端刷爆但计数器几乎不动 | 该地址是许多用户的代理 | 把代理加入 `trusted_proxies`，这样就会使用客户端地址 |
| 限制从未触发 | `rate_limiter` 为 `database` 但数据表缺失（`auto_migrate` 关闭、模式未执行） | 执行 `../migrations/schema.sql` |
| 部署后计数器重置 | Redis 前缀改变，或 Redis 被清空 | 保持 `redis.prefix` 稳定 |
