# 快速开始
[English](01-Getting-Started.md) · [Русский](01-Getting-Started.ru.md) · [Deutsch](01-Getting-Started.de.md) · [Español](01-Getting-Started.es.md) · **中文** · [हिन्दी](01-Getting-Started.hi.md)

## 环境要求

| 要求 | 原因 |
|---|---|
| PHP 8.5.14+ | 需要 PHP 8.5.14，CI 在 PHP 8.5.14 上运行 |
| `ext-json` | 载荷扫描、事件上下文、管理后台响应 |
| `ext-mbstring` | 多字节安全的载荷检查 |
| `ext-mysqli`（可选） | MySQL 封禁存储、数据库速率限制器、管理后台 |
| `ext-redis`（可选） | 用于高并发流量的 Redis 速率限制器 |
| `ext-curl`（可选） | AbuseIPDB.com / AbuseIPDB.ru 信誉查询与 Have I Been Pwned 泄露密码查询 |

## 安装

```bash
composer require paulmann/php-shield
```

没有 MySQL？用各组件自行拼装，并提供自己的 `BlockStoreInterface` 和
`RateLimiterInterface`——检测、请求头处理和统计在没有数据库时依然可用：

```php
$shield = ShieldFactory::createWithComponents($blockStore, $myRateLimiter, $config);
```

## 第一个请求

```php
<?php
require 'vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;

$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';              // journal everything, block nothing

$mysqli = new mysqli('127.0.0.1', 'user', 'pass', 'dbname');
$shield = ShieldFactory::create($config, $mysqli);

$decision = $shield->inspect(array_merge($_GET, $_POST), $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}

// Application logic continues...
```

就这样运行几天。不会封禁任何请求，所有可疑内容都会连同规则名称、分值和字段
写入 `php_shield_incidents`。这张表就是你调整规则的依据。

## 决策数组

| 键 | 类型 | 含义 |
|---|---|---|
| `blocked` | bool | 请求是否可以继续 |
| `status` | int | 要发送的 HTTP 状态码（403、429 或 200） |
| `reason` | string | 机器可读的原因码，见下文 |
| `detail` | string | 人类可读的说明，可以安全地写入日志 |
| `score` | int | 所有命中的累计分值 |
| `findings` | string[] | 规则名称，或 `ip_reputation:<provider>` |

原因码：`ip_blocked`、`too_many_failures`、`rate_limited`、`ip_reputation`、`threat_detected`、
`challenge_required`、`suspicious_user_agent`、`spoofed_crawler`、`country_blocked`。

`isRequestAllowed()` 返回同一个决策的布尔简化结果。

## 检查顺序

这个顺序是固定且有意的——便宜的检查永远不会排在昂贵的检查之后：

1. 总开关 `enabled` → 放行；
2. 受信任地址 → 放行，永不封禁，永不计入统计；
3. 当前生效的封禁 → 拒绝，403 `ip_blocked`；
4. GeoIP 国家策略（启用时）→ 拒绝，403 `country_blocked` 或挑战；
5. 爬虫验证（启用时）→ 拒绝，403 `spoofed_crawler` 或挑战；
6. 失败尝试计数器超过 `max_failed_attempts` → 封禁一次，拒绝 403；
7. 速率限制 → 拒绝，429 `rate_limited`（在 `monitor` 模式下记录日志）；
8. IP 信誉 → 封禁、记录或忽略；
9. `whitelisted_paths`（严格规范化路径）→ 跳过第 10–11 步；
10. 载荷扫描（GET、POST、`REQUEST_URI`）→ 评分、记录、封禁、放行；
11. 请求头扫描（User-Agent）→ 记录或封禁；
12. 放行。

## 状态保存在哪里

使用 MySQL 时，数据表会在首次使用时创建（`auto_migrate`）。在生产环境中，先手动执行一次
`../migrations/schema.sql`，并把 `auto_migrate` 设为 `false`，这样请求路径上就不会执行
任何 DDL。数据表清单与维护 SQL：[状态与存储](06-State-and-Storage.zh.md)。

## 后续步骤

1. 阅读[配置参考](02-Configuration.zh.md)，设置 `trusted_ips` 和 `trusted_proxies`。
2. 根据[检测规则](03-Detection-Rules.zh.md)进行调整。
3. 添加信誉查询：[IP 信誉](04-IP-Reputation.zh.md)。
4. 有意识地切换模式：[运行模式与封禁时长](05-Modes-and-Blocks.zh.md)。
5. 上线前：[上线检查清单](10-Production-Checklist.zh.md)。
