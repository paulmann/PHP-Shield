# 运行模式与封禁时长
[English](05-Modes-and-Blocks.md) · [Русский](05-Modes-and-Blocks.ru.md) · [Deutsch](05-Modes-and-Blocks.de.md) · [Español](05-Modes-and-Blocks.es.md) · **中文** · [हिन्दी](05-Modes-and-Blocks.hi.md)

## 三种模式

| 模式 | 严重命中 | 可疑命中 | 速率限制 |
|---|---|---|---|
| `monitor` | 记录 | 每 10 分钟记录一次 | 记录 |
| `challenge` | `403 challenge_required`，不封禁 | 记录 | 封禁 + `429` |
| `block` | 按严重级别对应的时长封禁 + `403` | 记录 | 封禁 + `429` |

`monitor` 是故意设为默认值的：签名检测需要针对每个应用进行调整，而从 `block` 模式
开始会让运维人员学会关闭它。

`challenge` 拒绝请求但不记住地址——当同一个 NAT 地址服务大量合法用户，而你完全不想
封禁时很有用。

## 封禁时长

时长 = `block_duration` × `severity_block_multipliers[severity]`：

| 严重级别 | 倍数 | 默认时长（`block_duration` = 3600） |
|---|---|---|
| `low` | 0.5 | 30 分钟 |
| `medium` | 1.0 | 1 小时 |
| `high` | 4.0 | 4 小时 |
| `critical` | 12.0 | 12 小时 |

严重级别来自命中项：`critical` 规则分数加上信誉会产生 `critical`，单个可疑请求头
则产生 `low`。速率限制封禁使用自己的短窗口 `rate_limit_block_duration`（300 秒），
因此来自共享或 NAT 地址的突发流量不会把整个办公室锁在门外一小时。

过期时间由数据库计算（`NOW()`、`DATE_ADD`），从不由 PHP 计算。因此 PHP 与 MySQL 之间的
时区差异不会让刚建立的封禁立即过期——这个缺陷在 1.x 中存在过（ADR-009）。

## 永久封禁

永久封禁永远不会自动发生。它是运维人员的操作：

```php
$state = $shield->middleware();
$state->blockPermanently('203.0.113.5', 'manual decision after review');
```

或者使用管理后台中的“永久封禁”表单。其他所有封禁都会自行过期。

## 失败尝试升级

当 `recordFailedAttempt()` 把计数器推到 `max_failed_attempts`（25）时，来自该地址的下一个
请求会被封禁一次，随后计数器清零：

```php
// in your login handler, after a wrong password
$shield->middleware()->recordFailedAttempt($clientIp);
```

这是唯一一条没有检测命中也会封禁的路径；它之所以存在，是因为撞库攻击会产生完全合法的
HTTP 请求。

## 推广上线时选择模式

| 阶段 | 模式 | 关注内容 |
|---|---|---|
| 1. 观察 | `monitor` | `php_shield_incidents`：哪些规则在哪些端点上触发 |
| 2. 调整 | `monitor` | 降低噪音规则的分值，按端点禁用规则，扩大 `trusted_ips` |
| 3. 执行 | `block` | 403/429 比率，以及是否出现支持工单 |
| 4. 信誉 | `block` | 开启 `ip_reputation`，先使用较高的 `block_score`，再逐步降低 |

要预期会反复调整阈值：接受丰富用户输入的新功能会开始产生命中，而事件日志会在用户
抱怨之前告诉你。
