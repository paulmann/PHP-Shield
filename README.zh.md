![PHP Shield — modular request firewall for PHP](assets/social-preview.png)

# PHP Shield

**面向 PHP 的模块化请求防火墙**：本地威胁检测、IPv4/IPv6 信誉查询（AbuseIPDB.com 与 AbuseIPDB.ru）、速率限制、按严重级别决定封禁时长的 IP 封禁、事件日志以及管理后台。

[English](README.md) · [Русский](README.ru.md) · [Deutsch](README.de.md) · [Español](README.es.md) · **中文** · [हिन्दी](README.hi.md)

[![CI](https://github.com/paulmann/PHP-Shield/actions/workflows/ci.yml/badge.svg)](https://github.com/paulmann/PHP-Shield/actions)
[![PHP Version](https://img.shields.io/badge/php-8.5.14%2B-blue)](https://php.net)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen)](phpstan.neon)
[![Tests](https://img.shields.io/badge/tests-277-brightgreen)](tests)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Wiki](https://img.shields.io/badge/docs-wiki-blue)](https://github.com/paulmann/PHP-Shield/wiki)

## 目录

- [功能说明](#功能说明)
- [一次请求如何被判定](#一次请求如何被判定)
- [环境要求](#环境要求)
- [安装](#安装)
- [快速开始](#快速开始)
- [决策数组](#决策数组)
- IP 信誉数据源 AbuseIPDB.com 与 AbuseIPDB.ru
- [检测规则](#检测规则)
- [运行模式与封禁时长](#运行模式与封禁时长)
- [速率限制](#速率限制)
- [状态 API](#状态-api)
- [管理后台](#管理后台)
- [反向代理与客户端 IP](#反向代理与客户端-ip)
- [架构](#架构)
- [测试](#测试)
- [上线检查清单](#上线检查清单)
- [文档](#文档)
- [贡献](#贡献)
- [许可证](#许可证)
- [致谢](#致谢)

## 功能说明

唯一的入口 `Deynekin\PhpShield\Middleware\Shield::inspect()` 只回答一个问题：**这个请求可以继续吗，如果不可以，为什么？**

它把四层组合在一起：

| 层 | 类 | 职责 |
|---|---|---|
| 决策 | `Middleware\Shield` | 速率限制、载荷与请求头扫描、IP 信誉、最终裁决 |
| 状态 | `Middleware\SecurityMiddleware` | 封禁、事件日志、失败尝试计数、清理、统计 |
| 检测 | `Detection\*` | 可插拔规则，为载荷打分 |
| 知识 | `ThreatIntel\*` | AbuseIPDB.com / AbuseIPDB.ru 信誉查询，含缓存与熔断器 |

有两条规则贯穿每一次决策：

- **单条命中永远不会导致永久封禁。** 载荷规则分数会累加并在超过 `block_threshold` 时封禁；高置信度签名可单独越过阈值并触发临时封禁。永久封禁由运维人员决定，而不是由正则表达式决定。
- **遇到基础设施故障时绝不失败关闭。** 数据库或 API 中断意味着“没有数据”，而不是“拒绝”——参见 [ADR-006](docs/adr.md)。

PHP Shield **不是**什么：它不能替代预处理语句、输出转义、CSP、身份认证或会话安全。它换来的是时间与可见性，而不是修复应用本身的缺陷。

## 一次请求如何被判定

`inspect()` 按固定顺序逐层检查：先做便宜的检查，网络查询放在最后，可信地址在任何工作之前直接放行。所有分支最终都落到同一个决策数组：`blocked`、`status`、`reason`、`detail`、`score` 与 `findings`。

```mermaid
flowchart TD
    REQ(["HTTP 请求"]) --> INSPECT["Shield::inspect()"]
    INSPECT --> ENABLED{"已启用？"}
    ENABLED -->|否| ALLOW(["放行"])
    ENABLED -->|是| TRUSTED{"客户端 IP 在 trusted_ips 中？"}
    TRUSTED -->|是，不计数| ALLOW
    TRUSTED -->|否| BLOCKED{"地址已被封禁？"}
    BLOCKED -->|是| DENY403["403 ip_blocked"]
    BLOCKED -->|否| FAILS{"失败次数达到上限？"}
    FAILS -->|是| BLOCK1["封禁一次"]
    BLOCK1 --> DENY403B["403 too_many_failures"]
    FAILS -->|否| RATE{"超出速率限制？"}
    RATE -->|是| BLOCK2["封禁 300 秒"]
    BLOCK2 --> DENY429["429 rate_limited"]
    RATE -->|否| REPUTATION["IP 信誉：缓存、备用提供商、熔断器"]
    REPUTATION --> SCORED{"滥用评分"}
    SCORED -->|达到 block_score| BLOCK3["封禁并记录事件"]
    BLOCK3 --> DENY403C["403 ip_reputation"]
    SCORED -->|达到 flag_score| JOURNAL1["仅记录"]
    JOURNAL1 --> SCAN["载荷检测：14 条规则，扫描 GET、POST、REQUEST_URI"]
    SCORED -->|低于阈值、无数据或故障| SCAN
    SCAN --> FINDING{"评分"}
    FINDING -->|block 模式且达到阈值| BLOCK4["记录并封禁"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge 模式且达到阈值| DENY403E["403 challenge_required"]
    FINDING -->|可疑| JOURNAL2["每 10 分钟记录一次"]
    JOURNAL2 --> HEADERS["请求头检测：User-Agent"]
    FINDING -->|干净| HEADERS
    HEADERS -->|扫描器| JOURNAL3["记录或封禁"]
    HEADERS -->|干净| ALLOW
    JOURNAL3 --> ALLOW
    ALLOW --> DECISION["决策数组：blocked、status、reason、detail、score、findings"]
    DENY403 --> DECISION
    DENY403B --> DECISION
    DENY429 --> DECISION
    DENY403C --> DECISION
    DENY403D --> DECISION
    DENY403E --> DECISION
    DECISION --> APP(["应用继续执行或返回错误"])
    classDef allow fill:#d3f9d8,stroke:#2f9e44,color:#000000
    classDef deny fill:#ffe3e3,stroke:#c92a2a,color:#000000
    classDef step fill:#e7f5ff,stroke:#1c7ed6,color:#000000
    class ALLOW,APP allow
    class DENY403,DENY403B,DENY429,DENY403C,DENY403D,DENY403E deny
    class INSPECT,SCAN,DECISION step
```

模式分支放在评分旁边而不是最上方：`monitor` 与 `challenge` 改变的是对命中的反应，而不是检查顺序。

## 环境要求

- PHP 8.5.14+，`ext-json`，`ext-mbstring`
- 可选：`ext-mysqli`（MySQL 存储、管理后台），`ext-redis`（Redis 速率限制器），`ext-curl`（IP 信誉与泄露密码查询）

## 安装

```bash
composer require paulmann/php-shield
```

## 快速开始

```php
<?php
require 'vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;

$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';              // start safe, switch to "block" after tuning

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

没有 MySQL？改为用各组件自行拼装——本地检测、请求头处理和统计依然可用：

```php
$shield = ShieldFactory::createWithComponents(
    $blockStore,                                  // your BlockStoreInterface implementation
    new \Deynekin\PhpShield\RateLimiting\RedisRateLimiter($redis),
    $config
);
```

## 决策数组

`inspect()` 返回：

```php
[
    'blocked'  => true,                 // may the request proceed?
    'status'   => 403,                  // HTTP status to send
    'reason'   => 'threat_detected',    // machine-readable code
    'detail'   => '...',                // human-readable text
    'score'    => 90,                   // accumulated score
    'findings' => ['security_policy_violation'], // rule names only when expose_findings=true
]
```

原因码：`ip_blocked`、`too_many_failures`、`rate_limited`、`ip_reputation`、`threat_detected`、`challenge_required`、`suspicious_user_agent`、`spoofed_crawler`、`country_blocked`。

检查顺序是固定且有意的：总开关 → 受信任地址（永不封禁、永不计入统计）→ 当前生效的封禁 → 爬虫验证（启用时）→ 失败尝试计数器 → 速率限制 → IP 信誉 → whitelisted_paths 路径检查 → 载荷扫描 → 请求头扫描 → 放行。

如果只需要一个布尔结果，可以用相同的参数调用 `isRequestAllowed()`。

## IP 信誉：AbuseIPDB.com 和 AbuseIPDB.ru

这两个服务实现同一套 API v2 约定（`/check`、`Key:` 头、相同的响应封装），因此一个客户端即可同时服务两者，检查器会依次尝试它们。

信誉层**默认是异步的**：请求永远不会等待 AbuseIPDB。已知地址直接从缓存得到答复，未知地址通过单条 `INSERT` 进入队列，而由 worker 在带外填充缓存。只有低流量端点、测试或 CLI 工具才切换到 `'mode' => 'sync'`。

| 模式 | 请求路径 | 判定生效时机 |
|---|---|---|
| `async`（默认） | 读取缓存，最多向 `php_shield_reputation_queue` 执行一条 `INSERT` | 从 worker 存入答复之后的下一个请求起 |
| `sync` | 一次 HTTP 调用，受 `timeout` 限制 | 立即生效 |

```bash
# cron: fill the reputation cache every minute
* * * * * php /path/to/PHP-Shield/tools/reputation-worker.php >> /var/log/php-shield-reputation.log 2>&1

php tools/reputation-worker.php --status         # queue size and providers
php tools/reputation-worker.php --ip=8.8.8.8     # one address now (debugging)
```

```php
$config['ip_reputation'] = [
    'enabled' => true,
    'block_score' => 75,   // abuseConfidenceScore that blocks
    'flag_score' => 25,    // score that is only journaled
    'cache_ttl' => 86400,
    'max_age_days' => 90,
    'timeout' => 2,        // sync mode only
    'queue_batch' => 50,   // addresses claimed per worker run
    'per_run' => 100,      // lookups per worker run (quota guard)
    'retry_after' => 300,  // retry delay after a failed lookup
    'providers' => [
        ['name' => 'abuseipdb.com', 'base_url' => 'https://api.abuseipdb.com/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_API_KEY'],
        ['name' => 'abuseipdb.ru',  'base_url' => 'https://abuseipdb.ru/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_RU_API_KEY'],
    ],
];
```

```bash
export ABUSEIPDB_API_KEY=[redacted]          # or put the key in the config, never in git
php tools/live-abuseipdb.php 8.8.8.8
```

生产环境中真正要紧的行为：

- 答复会按 `cache_ttl` 秒缓存——一次突发流量只消耗一次查询，并且只会查询公网地址；
- worker 遵守 `per_run`，因此每日配额是被逐渐消耗，而不是一次突发用尽；
- 查询失败的地址会带着 `retry_after` 退避继续留在队列中——API 故障不会让 worker 空转；
- 新地址的首次访问从不会被延迟，也从不会*因为* AbuseIPDB 而被阻断：信誉层会在后续请求中确认或解除它（ADR-010）；
- 第一个给出答复的提供方即胜出；若它失败，则尝试下一个；
- `429` 从不在进程内重试：会针对后续所有查询遵守通告的时间窗口；
- 在连续出现 `circuit_breaker.failures` 次错误之后，该提供方会被跳过 `cooldown` 秒；
- `null` 答复、超时或配额错误从不会阻断请求；
- 在 `monitor` 模式下，高分只被记录，不会阻断。

## 检测规则

| 规则 | 类别 | 分值 | 说明 |
|---|---|---|---|
| `sql_injection` | 注入 | 25–80 | `UNION SELECT`、堆叠查询、`SLEEP`、`WAITFOR`、恒真条件、注释/`CHAR()`/`CONCAT()` 混淆 |
| `xss` | xss | 40–90 | script/iframe/object 标签、`on*` 事件处理器、`javascript:`/`data:` URI、`srcdoc` |
| `command_injection` | 注入 | 60–85 | `system()` 系列函数、分隔符/换行、`$()`、`${IFS}`、管道、反引号、Windows shell |
| `path_traversal` | 路径 | 60–95 | 重复的 `../`、`/etc/passwd`、`.ssh`、`/proc/self`、编码穿越、`.htaccess` |
| `file_inclusion` | 包含 | 60–90 | 远程包含、`php://`、`data://`、`expect://`、`phar://`、`zip://` 包装器 |
| `suspicious_header` | 请求头 | 60–70 | 扫描器 User-Agent（sqlmap、nikto、nmap、nuclei、ffuf 等） |
| `xxe` | 注入 | 55–75 | XML 外部实体（`<!ENTITY`、`SYSTEM "file://…"`） |
| `ssti` | 注入 | 35–75 | 模板注入（`{{7*7}}`、`__class__` 链、`{% include %}`） |
| `nosql_injection` | 注入 | 45–55 | `$ne`/`$where` 操作符、JSON 操作符载荷、`__proto__` |
| `deserialization` | 注入 | 55–80 | PHP 序列化对象、Java 流、gadget 类名 |
| `webshell` | webshell | 70–85 | webshell 名称、`eval(base64_decode())`、超全局变量执行 |
| `header_injection` | 请求头 | 55–70 | CRLF/`%0d%0a` 响应头拆分 |
| `ssrf` | ssrf | 55–75 | 云元数据、`gopher://`/`dict://`、内网 URL |
| `probe_path` | probe | 25–60 | `/.env`、`/.git/`、`wp-admin`、phpMyAdmin、备份/转储文件 |

值会以原始形式以及最多三轮解码后的形式进行扫描（URL 解码、`stripslashes`、HTML 实体、去除 NUL），同时扫描参数名、原始 `REQUEST_URI`、原始请求体/JSON（最多 `max_body_scan_bytes`）以及 `scan_headers` 中列出的请求头。每条规则对每个字段只记录一次命中，所以二次编码的载荷无法虚增自己的分值。

### 自定义规则

```php
use Deynekin\PhpShield\Detection\AbstractRule;
use Deynekin\PhpShield\Detection\RuleFactory;

final class MyRule extends AbstractRule
{
    public function getName(): string { return 'my_rule'; }
    public function getCategory(): string { return 'custom'; }

    public function check(string $value, string $fieldName): array
    {
        return $this->match('/evil/i', $value, $fieldName, 45, 'Custom evil pattern');
    }
}

RuleFactory::register('my_rule', MyRule::class);
```

其他保护层——GeoIP 国家封禁、签名的外部规则源、FCrDNS 爬虫验证、固定解析结果的 SSRF 出站传输、Argon2id 与泄露密码辅助工具，以及只读恶意软件扫描器——详见 [Additional protections](https://github.com/paulmann/PHP-Shield/wiki/16-Additional-Protections)。

## 运行模式与封禁时长

| 模式 | 行为 |
|---|---|
| `monitor` | 一切都会写入日志，不做任何封禁 |
| `challenge` | 严重命中会以 403 `challenge_required` 拒绝，但不封禁 |
| `block` | 严重命中会按严重级别对应的时长封禁该地址 |

封禁时长 = `block_duration` × `severity_block_multipliers`：

| 严重级别 | 倍数 | 默认时长 |
|---|---|---|
| `low` | 0.5 | 30 分钟 |
| `medium` | 1 | 1 小时 |
| `high` | 4 | 4 小时 |
| `critical` | 12 | 12 小时 |

速率限制有自己独立的短窗口（`rate_limit_block_duration`，300 秒），这样来自共享/NAT 地址的突发流量就不会把整个办公室锁在门外。永久封禁永远不会自动发生：它只能由运维人员在后台执行，或通过调用 `blockPermanently()` 完成。

## 速率限制

| 后端 | 计数方式 | 适用场景 |
|---|---|---|
| `DatabaseRateLimiter` | 在 `php_shield_rate_counters` 上使用加权双桶滑动窗口：每个键和窗口桶一行，原子更新；前一桶按当前窗口剩余时间加权 | 低到中等流量；需要按计划调用 `prune()` |
| `RedisRateLimiter` | 单个原子 Lua 脚本更新每个键的哈希（窗口起点、当前和上一桶计数）及 TTL；前一桶按剩余时间加权 | 高并发流量；Redis 故障时访客路径失败开放并记录日志，管理员登录失败关闭 |

默认限制为每个地址、每个端点 60 次/分钟、1 000 次/小时和 10 000 次/天。两个后端都实现了 `RateLimiterInterface`，因此可以接入已有的限流器。

## 状态 API

```php
$state = $shield->middleware();

$state->isIpBlocked('203.0.113.5');
$state->blockIp('203.0.113.5', 'scanner', SecurityMiddleware::SEVERITY_HIGH);
$state->blockPermanently('203.0.113.5', 'manual decision');   // operator only
$state->unblockIp('203.0.113.5');

$state->recordFailedAttempt('203.0.113.5');   // e.g. from your login handler
$state->failedAttempts('203.0.113.5');
$state->clearFailedAttempts('203.0.113.5');

$state->recordIncident('203.0.113.5', 'login_bruteforce', 'Ten failed logins', 'high');
$state->recentIncidentCount('203.0.113.5', 600);
$state->activeBlocks(50);
$state->stats();
$state->cleanup(30);        // retention: expired blocks, old incidents, stale counters
```

当失败尝试计数器达到 `max_failed_attempts`（25）时，来自该地址的下一个请求会被封禁一次，随后计数器清零。

数据表：`php_shield_ip_blocks`、`php_shield_incidents`、`php_shield_failed_attempts`、`php_shield_admin_login_attempts`、`php_shield_totp_counters`、`php_shield_rate_counters`、`php_shield_ip_reputation`、`php_shield_reputation_queue`。所有过期时间都由数据库计算（`NOW()`、`DATE_ADD`），因此 PHP 与 MySQL 之间的时区差异不会让刚建立的封禁提前失效。

## 管理后台

`public/admin/index.php`——统计信息、当前生效的封禁、手动封禁/解封、脱敏后的配置。

- 每个 POST（包括登录）都带有按会话生成的防 CSRF 令牌，并在每次成功改变状态后轮换；
- 登录按 IP 通过限流器（`admin.login_limit` / `admin.login_window`）限制；服务端失败计数器（`php_shield_admin_login_attempts`，5 次失败 → 锁定 5 分钟）在会话丢失后仍然有效，会话锁作为纵深防御；后端不可用时管理员登录失败关闭（503 + 日志）；登录时会重新生成会话 ID；
- 会话 Cookie 设置了 `HttpOnly`、`SameSite=Strict`，在 HTTPS 下为 `Secure`，并启用了严格会话模式；
- 配置导出在渲染前会对密码、令牌和密钥做脱敏处理；
- 配置了可选的 TOTP 两步验证（`admin.totp_secret`，RFC 6238，30 秒，6 位；必须是解码至少 16 字节的合法 base32）时会强制校验；已接受的时间步只能使用一次（新会话重放也会失败），非法密钥抛出 `ConfigurationException`；
- 管理员操作（登录、退出、封禁、解封）会以 `admin_*` 记录写入事件日志并显示在面板中；
- 面板要求从环境读取 `DB_HOST`、`DB_USER`、`DB_PASS` 和 `DB_NAME`（不回退到 `root` 或空密码）；
- **IP 允许列表**（`admin.allowed_ips`，**默认关闭**并在面板中显示警告）可将面板限制在已知网络内；列表之外的地址会在面板连接数据库之前收到 `403`。

生成密码哈希，并在 Web 服务器层面也对该端点加以保护：

```bash
php -r "echo password_hash('your-secret', PASSWORD_DEFAULT), PHP_EOL;"
```

## 反向代理与客户端 IP

只有当 `REMOTE_ADDR` 位于 `trusted_proxies` 中时才会采信 `X-Forwarded-For`，并且链是**从右向左**读取的，会跳过受信任的跳点：

```text
X-Forwarded-For: 1.2.3.4, 203.0.113.9      (client-supplied, added by nginx)
REMOTE_ADDR:     10.0.0.5                  (trusted proxy)
→ client = 203.0.113.9
```

如果改为读取最左侧的条目，任何客户端都能自行选择地址——若再配上一条与之匹配的 `trusted_ips` 记录，就能绕过整个防护。这是一个真实存在的缺陷，已在 2.0.0 中修复，并记录在[安全审查](docs/security-review.md)中。

## 架构

```text
src/
├── ShieldFactory.php              ← wiring from configuration
├── Middleware/
│   ├── Shield.php                 ← decision: inspect() / isRequestAllowed()
│   └── SecurityMiddleware.php     ← state: blocks, incidents, counters, cleanup
├── Detection/                     ← rules + registry
├── ThreatIntel/                   ← AbuseIPDB.com / .ru, cache, circuit breaker
├── Ip/                            ← safe client IP resolution, CIDR
├── RateLimiting/                  ← database + Redis limiters
├── Storage/                       ← block store interfaces + MySQL
├── Admin/                         ← dashboard logic, sessions, CSRF
├── Support/                       ← typed config, redaction, headers
└── Exception/
```

设计决策、备选方案及其后果记录在 [docs/adr.md](docs/adr.md) 中。

## 测试

```bash
composer test          # PHPUnit, 277 tests, no database needed
composer phpstan       # level max, zero errors
composer cs-check      # coding standard

# real MySQL (creates its own tables, never drops a database)
MYSQL_PWD=... php -d extension=mysqli tools/db-selftest.php php_shield_test

# live AbuseIPDB check (key from the environment)
ABUSEIPDB_API_KEY=[redacted] php tools/live-abuseipdb.php 8.8.8.8
```

CI 会运行 PHP 8.5.14、PHPUnit、PHPStan 最高级别、编码规范检查，并对每个 PHP 文件做语法检查。

## 上线检查清单

1. 先在 `monitor` 模式下运行几天。
2. 查看 `php_shield_incidents`，调整 `block_threshold` / 关闭噪音较大的规则。
3. 执行 `migrations/schema.sql`，并把 `auto_migrate` 设为 `false`——`config/production.php` 是预设配置，还会从环境读取管理和代理设置。
4. 面向高并发流量时，把速率限制器切换为 Redis。
5. 如果位于反向代理之后，请填写 `trusted_proxies`——转发头**仅**从这些地址采信，且链是从右向左读取的。
6. 保护管理后台；设置强密码哈希，填写 `admin.allowed_ips`，考虑配置 `admin.totp_secret`，并仅通过 `DB_*` 环境变量提供数据库凭据。
7. 为 `cleanup()`（保留期清理）和 `DatabaseRateLimiter::prune()` 安排定时任务。
8. 通过 AbuseIPDB.com 启用 `ip_reputation`，把 AbuseIPDB.ru 留作回退。
9. 在请求处理的早期加入 `SecurityHeaders::send()`。
10. 切换到 `block` 模式，并观察一天的 403/429 比率。

## 文档

- [Wiki](https://github.com/paulmann/PHP-Shield/wiki)——配置参考、实战配方、故障排查、升级指南
- [架构决策记录](docs/adr.md)
- [安全审查](docs/security-review.md)——发现的问题及其修复
- [参考适配器](integration/abuseipdb-ru/README.md)——用本包替换手写的 AbuseIPDB.RU 中间件
- [SECURITY.md](SECURITY.md)——如何报告漏洞
- [AGENTS.md](AGENTS.md)——面向 AI 编码代理的说明

## 贡献

请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)：编码规范、静态分析、测试和评审清单。欢迎提交 Issue 和 Pull Request；安全报告请通过 [SECURITY.md](SECURITY.md) 提交。

## 许可证

MIT——参见 [LICENSE](LICENSE)。

## 致谢

由 Mikhail Deynekin 构建。严重级别策略以及状态与检测的职责划分，源自在 AbuseIPDB.RU 上使用的独立中间件，以及 PHP-Form-Spam-Checker 的 WAF。

---

[English](README.md) · [Русский](README.ru.md) · [Deutsch](README.de.md) · [Español](README.es.md) · **中文** · [हिन्दी](README.hi.md)
