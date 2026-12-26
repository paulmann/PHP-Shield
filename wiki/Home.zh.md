# PHP Shield
[English](Home.md) · [Русский](Home.ru.md) · [Deutsch](Home.de.md) · [Español](Home.es.md) · **中文** · [हिन्दी](Home.hi.md)

![PHP Shield](https://raw.githubusercontent.com/paulmann/PHP-Shield/main/assets/social-preview.png)

**面向 PHP 的模块化请求防火墙**：本地威胁检测、IPv4/IPv6 信誉查询（AbuseIPDB.com
与 AbuseIPDB.ru）、速率限制、按严重级别决定封禁时长的 IP 封禁、事件日志以及
管理后台。

唯一的入口 `Deynekin\PhpShield\Middleware\Shield::inspect()` 只回答一个问题：**这个请求
可以继续吗，如果不可以，为什么？**

## 这是什么

| 层 | 类 | 职责 |
|---|---|---|
| 决策 | `Middleware\Shield` | 速率限制、载荷与请求头扫描、IP 信誉、最终裁决 |
| 状态 | `Middleware\SecurityMiddleware` | 封禁、事件日志、失败尝试计数、清理、统计 |
| 检测 | `Detection\*` | 为载荷打分的可插拔规则 |
| 知识 | `ThreatIntel\*` | AbuseIPDB.com / AbuseIPDB.ru 信誉查询，含缓存与熔断器 |

两条策略规则贯穿每一次决策：

- **单条命中永远不会封禁任何人。** 分数会累加，只有总分超过 `block_threshold` 才会
  封禁。永久封禁由运维人员决定，而不是由正则表达式决定。
- **遇到基础设施故障时绝不失败关闭。** 数据库、Redis 或 API 中断意味着“没有
  数据”，而不是“拒绝”。

## 一次请求如何被判定

`inspect()` 按固定顺序逐层检查：先做便宜的检查，网络查询放在最后，受信任地址在任何工作
之前直接放行。所有分支最终都落到同一个决策数组，因此无论请求被放行还是拒绝，调用方
读到的都是同一种结构。

```mermaid
flowchart TD
    REQ(["HTTP request"]) --> INSPECT["Shield::inspect()"]
    INSPECT --> ENABLED{"enabled?"}
    ENABLED -->|no| ALLOW(["allow"])
    ENABLED -->|yes| TRUSTED{"client IP in trusted_ips?"}
    TRUSTED -->|yes, never counted| ALLOW
    TRUSTED -->|no| BLOCKED{"address blocked?"}
    BLOCKED -->|yes| DENY403["403 ip_blocked"]
    BLOCKED -->|no| FAILS{"failed attempts at limit?"}
    FAILS -->|yes| BLOCK1["block once"]
    BLOCK1 --> DENY403B["403 too_many_failures"]
    FAILS -->|no| RATE{"rate limit exceeded?"}
    RATE -->|yes| BLOCK2["block 300 s"]
    BLOCK2 --> DENY429["429 rate_limited"]
    RATE -->|no| REPUTATION["IP reputation: cache, provider fallback, breaker"]
    REPUTATION --> SCORED{"abuse score"}
    SCORED -->|block_score and above| BLOCK3["block + incident"]
    BLOCK3 --> DENY403C["403 ip_reputation"]
    SCORED -->|flag_score and above| JOURNAL1["journal only"]
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI, raw body/JSON, headers"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent + scan_headers"]
    FINDING -->|clean| HEADERS
    HEADERS -->|scanner| JOURNAL3["journal or block"]
    HEADERS -->|clean| ALLOW
    JOURNAL3 --> ALLOW
    ALLOW --> DECISION["decision array: blocked, status, reason, detail, score, findings"]
    DENY403 --> DECISION
    DENY403B --> DECISION
    DENY429 --> DECISION
    DENY403C --> DECISION
    DENY403D --> DECISION
    DENY403E --> DECISION
    DECISION --> APP(["application or error response"])
    classDef allow fill:#d3f9d8,stroke:#2f9e44,color:#000000
    classDef deny fill:#ffe3e3,stroke:#c92a2a,color:#000000
    classDef step fill:#e7f5ff,stroke:#1c7ed6,color:#000000
    class ALLOW,APP allow
    class DENY403,DENY403B,DENY429,DENY403C,DENY403D,DENY403E deny
    class INSPECT,SCAN,DECISION step
```

模式分支放在评分旁边，而不是最上方：`monitor` 与 `challenge` 改变的是对命中的反应，
而不是检查顺序。检查顺序本身列在[快速开始](01-Getting-Started.zh.md)中。

## 它不是什么

它不能替代预处理语句、输出转义、CSP、身份认证或会话安全。它换来的是时间与可见性；
它不会修复应用本身的缺陷。

## 安装

```bash
composer require paulmann/php-shield
```

```php
$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';                 // start safe
$shield = ShieldFactory::create($config, new mysqli($host, $user, $pass, $db));

$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
```

## 下一步

| 如果你想…… | 阅读 |
|---|---|
| 安装并得到第一个决策 | [快速开始](01-Getting-Started.zh.md) |
| 了解每个配置键的作用 | [配置参考](02-Configuration.zh.md) |
| 理解或调整检测规则 | [检测规则](03-Detection-Rules.zh.md) |
| 使用 GeoIP 国家封禁、通行密钥、签名规则源或恶意软件扫描器 | [其他保护层](16-Additional-Protections.zh.md) |
| 启用 AbuseIPDB 信誉查询 | [IP 信誉](04-IP-Reputation.zh.md) |
| 理解运行模式与封禁时长 | [运行模式与封禁时长](05-Modes-and-Blocks.zh.md) |
| 处理封禁、事件和计数器 | [状态与存储](06-State-and-Storage.zh.md) |
| 选择速率限制器 | [速率限制](07-Rate-Limiting.zh.md) |
| 保护管理后台 | [管理后台](08-Admin-Dashboard.zh.md) |
| 部署在 nginx、Cloudflare 或负载均衡器之后 | [反向代理与客户端 IP](09-Reverse-Proxies.zh.md) |
| 部署到生产环境 | [上线检查清单](10-Production-Checklist.zh.md) |
| 修复某些异常行为 | [故障排查](11-Troubleshooting.zh.md) |
| 从 SecurityMiddleware 1.x 迁移 | [升级指南](12-Upgrading.zh.md) |
| 理解设计 | [架构](13-Architecture.zh.md) |
| 了解安全审查发现了什么 | [安全](14-Security.zh.md) |
| 运行测试和静态分析 | [开发](15-Development.zh.md) |

## 环境要求

- PHP 8.5.14+，`ext-json`，`ext-mbstring`
- 可选：`ext-mysqli`（MySQL 存储与管理后台），`ext-redis`（Redis 速率限制器），
  `ext-curl`（IP 信誉与泄露密码查询）

## 其他位置

- [仓库](https://github.com/paulmann/PHP-Shield) — 六种语言的 README：
  [English](https://github.com/paulmann/PHP-Shield/blob/main/README.md),
  [Русский](https://github.com/paulmann/PHP-Shield/blob/main/README.ru.md),
  [Deutsch](https://github.com/paulmann/PHP-Shield/blob/main/README.de.md),
  [Español](https://github.com/paulmann/PHP-Shield/blob/main/README.es.md),
  [中文](https://github.com/paulmann/PHP-Shield/blob/main/README.zh.md),
  [हिन्दी](https://github.com/paulmann/PHP-Shield/blob/main/README.hi.md)
- [架构决策记录](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md)
- [安全审查](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)
- [报告漏洞](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)

## 许可证

MIT。
