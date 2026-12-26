# 状态与存储
[English](06-State-and-Storage.md) · [Русский](06-State-and-Storage.ru.md) · [Deutsch](06-State-and-Storage.de.md) · [Español](06-State-and-Storage.es.md) · **中文** · [हिन्दी](06-State-and-Storage.hi.md)

`Middleware\SecurityMiddleware` 只负责状态，仅此而已：封禁、事件日志、失败尝试计数器、
清理和统计。它从不扫描载荷——那是决策层的职责（ADR-005）。

通过防护对象访问它：

```php
$state = $shield->middleware();
```

## 封禁

```php
$state->isIpBlocked('203.0.113.5');

$state->blockIp('203.0.113.5', 'scanner', $state::SEVERITY_HIGH);   // temporary, lifetime from severity
$state->blockPermanently('203.0.113.5', 'manual decision');          // operator only
$state->unblockIp('203.0.113.5');

$state->activeBlocks(50);      // the 50 newest active blocks, for a dashboard or a CLI report
```

具有非正时长的临时封禁永远不会变成永久封禁：当 `block_duration` 为 `0` 时 `blockIp()`
会忽略它，`AdminDashboard::blockIp()` 会应用 3600 秒的默认值，而
`MysqlBlockStore::block()` 对没有可用时长的临时封禁也会应用同样的 3600 秒默认值。只有
显式的 `permanent` 封禁才没有过期时间。

## 失败尝试

```php
$state->recordFailedAttempt('203.0.113.5');   // call it from your login handler
$state->failedAttempts('203.0.113.5');
$state->clearFailedAttempts('203.0.113.5');   // after a successful login
```

达到 `max_failed_attempts`（25）时，下一个请求会被封禁一次，然后计数器清零。

## 事件

```php
$state->recordIncident('203.0.113.5', 'login_bruteforce', 'Ten failed logins', 'high', ['endpoint' => '/login'], $userId);
$state->recentIncidentCount('203.0.113.5', 600);   // last 10 minutes
$state->recentIncidents(50);
```

`context` 参数在存储前会经过 `Support\PayloadRedactor` 脱敏（敏感键、对象、深度、
字符串长度和数组项限制），并且在编码为 JSON 时替换无效 UTF-8，因此二进制载荷不会
把威胁处理变成致命的 `JsonException`（这是 1.x 的缺陷），凭据也不会泄露到事件日志中。

## 统计与维护

```php
$stats = $state->stats();   // totals by type and severity, top addresses, active block count
$state->cleanup(30);        // retention in days: expired blocks, old incidents, stale counters/admin failures
```

两类清理都要安排计划：`cleanup()` 用于防护数据表，
`DatabaseRateLimiter::prune()` 用于速率限制表。

```sql
DELETE FROM php_shield_ip_blocks        WHERE block_type = 'temporary' AND expires_at <= NOW();
DELETE FROM php_shield_incidents        WHERE occurred_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
DELETE FROM php_shield_failed_attempts  WHERE last_attempt_at < DATE_SUB(NOW(), INTERVAL 1 DAY);
DELETE FROM php_shield_admin_login_attempts WHERE last_failure_at < DATE_SUB(NOW(), INTERVAL 1 DAY) AND (locked_until IS NULL OR locked_until < NOW());
DELETE FROM php_shield_rate_counters    WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
DELETE FROM php_shield_ip_reputation    WHERE expires_at <= NOW();
```

## 数据表

| 表 | 内容 |
|---|---|
| `php_shield_ip_blocks` | 临时和永久封禁，包含 `severity`、`reason` 和 `expires_at` |
| `php_shield_incidents` | 事件日志：类型、严重级别、描述、JSON 上下文、地址、用户 ID |
| `php_shield_failed_attempts` | 按地址计数的计数器，以及最后一次尝试时间 |
| `php_shield_admin_login_attempts` | 服务端管理员登录失败计数器、最后一次失败和 `locked_until`，键为 `admin_login:<client IP>` |
| `php_shield_totp_counters` | 按管理员密钥 SHA-256 记录的最高已接受 TOTP 时间步；使验证码只能使用一次 |
| `php_shield_reputation_queue` | 等待 AbuseIPDB 查询的地址（异步模式），包含尝试次数和 `next_attempt_at` |
| `php_shield_rate_counters` | 滑动窗口桶：每个速率限制键和窗口起点一行，包含命中次数；读取时对上一个桶加权 |
| `php_shield_ip_reputation` | 带过期时间的缓存信誉答复 |

模式定义是 `../migrations/schema.sql`。当 `auto_migrate` 为 `true` 时，数据表会在首次
使用时创建；在生产环境中执行一次模式定义并把 `auto_migrate` 设为 `false`（或使用
`../config/production.php`），这样请求路径上就不会运行 DDL。2.1 的表
`php_shield_rate_limit` 不再写入，升级后可以删除。

## 存储接口

| 接口 | 用途 |
|---|---|
| `Storage\BlockStoreInterface` | 封禁、事件、统计——状态存储必须实现的最小集合 |
| `Storage\FailedAttemptStoreInterface` | 可选：计数器和升级 |
| `Storage\MaintenanceStoreInterface` | 可选：保留期清理和修剪 |
| `Storage\AdminLoginStoreInterface` | 可选：持久化的管理员失败计数器、锁定和清理 |
| `Storage\TotpReplayStoreInterface` | 可选：按密钥原子记录最高已用 TOTP 计数器 |

最小化的自定义存储只需实现第一个接口，防护会优雅降级：计数器和清理功能只是变得
不可用。当可选的持久化接口缺失时，管理后台路径会回退到会话锁定/TOTP 计数器；
`MysqlBlockStore` 实现了所有接口。

```php
$shield = ShieldFactory::createWithComponents($blockStore, $rateLimiter, $config);
```

自定义存储必须遵守时钟约定：在 SQL 中比较和计算过期时间
（`NOW()`、`DATE_ADD`、`DATE_SUB`），永远不要在 PHP 中使用 `date()`。
