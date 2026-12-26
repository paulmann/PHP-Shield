# 架构
[English](13-Architecture.md) · [Русский](13-Architecture.ru.md) · [Deutsch](13-Architecture.de.md) · [Español](13-Architecture.es.md) · **中文** · [हिन्दी](13-Architecture.hi.md)

## 四层，两个各司其职的类

```text
src/
├── ShieldFactory.php              ← wiring from configuration
├── Middleware/
│   ├── Shield.php                 ← decision: inspect() / isRequestAllowed()
│   └── SecurityMiddleware.php     ← state: blocks, incidents, counters, cleanup
├── Detection/                     ← rules + registry
├── ThreatIntel/                   ← AbuseIPDB.com / .ru, cache, circuit breaker
├── Ip/                            ← safe client IP resolution, CIDR, SSRF, FCrDNS
├── GeoIp/                         ← GeoIP country resolver
├── Scanner/                       ← read-only malware scanner
├── RateLimiting/                  ← database + Redis limiters
├── Storage/                       ← block store interfaces + MySQL
├── Admin/                         ← dashboard logic, sessions, CSRF
├── Support/                       ← typed config, redaction, headers
└── Exception/
```

| 层 | 类 | 负责 | 不得 |
|---|---|---|---|
| 决策 | `Middleware\Shield` | 速率限制、载荷与请求头扫描、信誉、最终裁决 | 直接写入存储 |
| 状态 | `Middleware\SecurityMiddleware` | 封禁、事件日志、失败尝试计数器、清理、统计 | 检测任何内容 |
| 检测 | `Detection\*` | 为一个值打分，每个关注点一条规则 | 了解存储 |
| 知识 | `ThreatIntel\*` | 提供商答复、缓存、熔断器 | 封禁请求 |

```mermaid
flowchart LR
    APP["Application code"] --> SH["Shield: the decision"]
    SH --> DET["Detection rules: 14 rules and the registry"]
    SH --> TI["ReputationChecker: providers, cache, quota, breaker"]
    SH --> RL["RateLimiter: database or Redis"]
    SH --> SM["SecurityMiddleware: the state"]
    SM --> BS["MysqlBlockStore"]
    SM --> STATS["incidents, counters, cleanup, statistics"]
    BS --> DB["php_shield_* tables"]
    RL --> DB
    TI --> DB
```

## 形态背后的决策

| ADR | 决策 | 后果 |
|---|---|---|
| [001](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md) | 每个检测类别都是一个实现 `RuleInterface` 的类，由 `RuleFactory` 构建 | 规则可以单独测试，项目无需 fork 即可注册自己的规则 |
| 002 | 分数会累加，只有总分超过 `block_threshold` 才会封禁 | 没有正则表达式能永久封禁客户；永久封禁是运维人员的操作 |
| 003 | 转发头从右向左读取，且只来自 `trusted_proxies` | 没有客户端自选地址，也没有静默绕过 |
| 004 | `BlockStoreInterface` 和 `RateLimiterInterface` 是唯一的存储契约 | MySQL 只是其中一种实现；测试不需要任何服务 |
| 005 | 检测和状态是分离的类 | 各自拥有唯一事实来源；状态 API 可以从登录处理器或 CLI 使用 |
| 006 | 基础设施故障失败开放并记录日志 | 数据库或 API 故障不等于站点故障 |
| 007 | 两个 AbuseIPDB 服务共用一个客户端 | `.com`、`.ru` 或两者，按配置顺序使用，并由契约测试验证 |
| 008 | 缓存、配额窗口和熔断器位于 `/check` 之前 | 一次突发只消耗一次查询，故障提供商不消耗任何配额 |
| 009 | 每个过期时间都在 SQL 中计算 | 本库与时区无关；存储比较中禁止使用 `date()` |

完整文本（包含备选方案和被拒绝的选项）见
[docs/adr.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md)。

## 请求流程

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
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent"]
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

顺序就是设计：便宜的检查在前，网络在最后，受信任地址在任何工作开始之前直接退出。

## 扩展点

| 你想要 | 实现 | 接入方式 |
|---|---|---|
| 检测规则 | `Detection\AbstractRule` | `RuleFactory::register()`，然后加入 `enabled_rules` |
| 信誉提供商 | `ThreatIntel\ReputationProviderInterface` | `ShieldFactory::buildProviders()` |
| 存储后端 | `Storage\BlockStoreInterface`（+ 可选能力接口） | `ShieldFactory::createWithComponents()` |
| 速率限制器 | `RateLimiting\RateLimiterInterface` | `ShieldFactory::createWithComponents()` |
| 不同的客户端 IP 策略 | `Ip\IpResolver` | `createWithComponents(..., ipResolver: ...)` |
| GeoIP 提供商 | `GeoIp\CountryResolverInterface` | `Shield` / `createWithComponents(..., countryResolver: ...)` |

## 有意不包含的东西

- 插件、事件和容器：本库运行在别人的请求路径中，必须保持可预测；
- 队列或后台 worker：清理是计划任务调用，而不是守护进程；
- 为了存在而存在的第二套存储引擎：MySQL 和 Redis 覆盖了本项目面向的部署形态，其余
  留给应用通过接口实现。
