# 配置参考
[English](02-Configuration.md) · [Русский](02-Configuration.ru.md) · [Deutsch](02-Configuration.de.md) · [Español](02-Configuration.es.md) · **中文** · [हिन्दी](02-Configuration.hi.md)

`../config/default.php` 是带注释的参考，下面的每个默认值都引自其中。请通过
`Support\Config` 读取配置——错误的类型、未知的模式或未知的规则名称会抛出
`Deynekin\PhpShield\Exception\ConfigurationException`，而不是悄悄关闭保护。

## 开关与模式

| 键 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `true` | 整个防护的总开关 |
| `mode` | `monitor` | `monitor`、`challenge`、`block`；其他任何值都会抛出异常 |
| `enable_content_scanning` | `true` | 扫描 GET/POST 载荷 |
| `enable_header_scanning` | `true` | 扫描请求头（User-Agent 与 `scan_headers`） |
| `scan_request_uri` | `true` | 同时扫描 `REQUEST_URI`：从未到达应用的参数仍然会打到服务器 |
| `scan_raw_body` | `true` | 扫描原始请求体；JSON 会被递归解包，调用方也可以把它作为 `inspect()` 的第五个参数传入 |
| `max_body_scan_bytes` | `65536` | 请求体扫描的硬性上限；声明的 `Content-Length` 超过该值时将完全跳过对 `php://input` 的读取 |
| `scan_headers` | `HTTP_REFERER`, `HTTP_ORIGIN`, `HTTP_COOKIE`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_REAL_IP` | 用每条已启用规则检查的额外请求头 |
| `incident_throttle_seconds` | `600` | 来自同一地址的重复 monitor/flag 命中在每个窗口内最多记录一次 |

## 阈值与时长

| 键 | 默认值 | 说明 |
|---|---|---|
| `block_threshold` | `50` | 在 `block` 模式下触发封禁的分数 |
| `challenge_threshold` | `30` | 在 `challenge` 模式下拒绝请求的分数 |
| `suspicious_threshold` | `20` | 每 10 分钟记录一次，永不封禁 |
| `expose_findings` | `false` | 在决策的 `findings` 中返回命中的规则名称；默认情况下调用方只会得到通用的 `security_policy_violation`，详细信息保留在事件日志中 |
| `block_duration` | `3600` | 基础封禁时长（秒），会乘以严重级别对应的系数 |
| `rate_limit_block_duration` | `300` | 超出速率限制时应用的封禁时长 |
| `max_failed_attempts` | `25` | 地址被一次性封禁前的失败登录次数；`0` 表示禁用 |

`severity_block_multipliers` 把严重级别映射为时长倍数：`low` 0.5、`medium` 1.0、`high`
4.0、`critical` 12.0。使用默认的 `block_duration` 时，对应 30 分钟、1 小时、4 小时和 12
小时。永久封禁永远不会自动发生。

## 地址

| 键 | 默认值 | 说明 |
|---|---|---|
| `trusted_ips` | `127.0.0.1`, `::1` | 这里的每个地址都会绕过**所有**检查，并且永不计入统计；无效条目、裸 `0.0.0.0`/`::` 以及全匹配 `/0` 范围会在构造时抛出 `ConfigurationException` |
| `trusted_proxies` | 空 | 只有这些代理可以设置 `X-Forwarded-For` / `X-Real-IP`；转发链从右向左读取；无效范围和全匹配范围（`0.0.0.0/0`、`::/0`）会抛出 `ConfigurationException` |
| `blocked_ranges` | 空 | 精确 IP、CIDR、IPv4 通配符/分组范围（`192.0.2.*`、`192.0.2.[1-100]`）以及线性范围（`192.0.2.1-192.0.2.100`），会在查询封禁存储之前检查 |
| `whitelisted_paths` | 空 | 跳过载荷/请求头扫描的规范化 URL 路径模式（`/health`、`/api/public/*`）；速率限制、封禁、GeoIP、爬虫验证和信誉查询仍然生效；编码/路径穿越/重复斜杠路径永远不会被加入白名单 |
| `crawler_verification.enabled` | `false` | 对声称是爬虫的请求进行 FCrDNS 验证（会在请求路径上增加 DNS 查询；结果缓存在信誉缓存中） |
| `crawler_verification.cache_ttl` | `3600` | 爬虫验证结果的缓存秒数 |
| `geoip.enabled` | `false` | 启用基于本地 GeoIP CSV 的国家封禁（见[其他保护层](16-Additional-Protections.zh.md)） |
| `geoip.database_path` | 空 | `CIDR,ISO3166` 行的 CSV 文件（支持 IPv4 和 IPv6 CIDR） |
| `geoip.blocked_countries` | `[]` | 以 `403 country_blocked` 拒绝的 ISO alpha-2 代码（在 `monitor` 模式下记录日志） |
| `geoip.allowed_countries` | `[]` | 非空时作为允许列表，只允许这些国家访问 |
| `rule_feed.enabled` | `false` | 从缓存的 Ed25519 信封加载已签名的额外规则 |
| `rule_feed.url` | 空 | 供 `tools/rules-feed.php` 使用的 HTTPS 规则源 URL |
| `rule_feed.public_key` | 空 | base64 编码的 Ed25519 公钥（32 字节） |
| `rule_feed.cache_file` | 空 | 在请求路径上读取并验证的本地缓存文件 |
| `rule_feed.max_rules` | `200` | 单个信封中接受的最大规则数 |
| `rule_feed.timeout` | `2` | 规则源更新超时时间（秒） |

两个列表都要保持精简。如果某个 `trusted_ips` 条目能通过伪造的转发头被客户端命中，
那就是彻底的绕过——这个缺陷在 1.x 中存在过，现在由 `IpResolverTest` 覆盖。

## 速率限制

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

每个条目都是 `['limit' => int, 'window' => seconds]`，按地址**和**端点分别应用。后端实现见
[速率限制](07-Rate-Limiting.zh.md)。

## 检测规则

| 键 | 默认值 | 说明 |
|---|---|---|
| `enabled_rules` | 全部十四条 | `sql_injection`、`xss`、`command_injection`、`path_traversal`、`file_inclusion`、`suspicious_header`、`xxe`、`ssti`、`nosql_injection`、`deserialization`、`webshell`、`header_injection`、`ssrf`、`probe_path`；未知名称会抛出异常 |
| `rules.<name>.enabled` | `true` | 按规则开关，用于在不修改注册表的情况下调整 |

规则分值与模式：[检测规则](03-Detection-Rules.zh.md)。

## IP 信誉

| 键 | 默认值 | 说明 |
|---|---|---|
| `ip_reputation.enabled` | `false` | 信誉查询消耗配额和网络时间；请有意识地启用 |
| `ip_reputation.block_score` | `75` | 触发封禁的 `abuseConfidenceScore` |
| `ip_reputation.flag_score` | `25` | 仅记录日志的分数 |
| `ip_reputation.cache_ttl` | `86400` | 缓存答复的可信秒数 |
| `ip_reputation.max_age_days` | `90` | 发送给 API 的 `maxAgeInDays` |
| `ip_reputation.timeout` | `2` | 单次请求超时时间（秒） |
| `ip_reputation.circuit_breaker.failures` | `5` | 跳过提供商前允许的连续错误次数 |
| `ip_reputation.circuit_breaker.cooldown` | `120` | 跳过故障提供商的秒数 |
| `ip_reputation.max_queue` | `10000` | 等待队列的硬性上限；`0` = 不限 |
| `ip_reputation.providers[]` | `.com`，然后是 `.ru` | 按顺序尝试；密钥来自 `api_key_env` |

完整行为、配额处理和回退顺序：[IP 信誉](04-IP-Reputation.zh.md)。

## 存储与速率限制器

| 键 | 默认值 | 说明 |
|---|---|---|
| `auto_migrate` | `true` | 首次使用时创建数据表；生产环境设为 `false` 并执行 `../migrations/schema.sql`（`../config/production.php` 会这样做） |
| `rate_limiter` | `database` | `database` 或 `redis`；其他任何值都会抛出异常 |
| `redis.host`, `redis.port` | `127.0.0.1`, `6379` | `RedisRateLimiter` 的连接配置 |
| `redis.password` | `null` | 在管理后台的配置转储中会被打码 |
| `redis.database` | `0` | Redis 数据库索引 |
| `redis.prefix` | `phpshield:rl:` | 键前缀 |

## 管理后台

| 键 | 默认值 | 说明 |
|---|---|---|
| `admin.enabled` | `true` | 管理后台是否可用 |
| `admin.username` | `admin` | 登录用户名 |
| `admin.password_hash` | 空 | `password_hash()` 的输出；为空会**完全禁用登录** |
| `admin.session_name` | `php_shield_admin` | 会话 Cookie 名称 |
| `admin.session_timeout` | `3600` | 空闲超时时间（秒） |
| `admin.cookie_samesite` | `Strict` | `Strict`、`Lax` 或 `None` |
| `admin.cookie_secure` | `null` | `null` 表示根据 `$_SERVER['HTTPS']` 决定 |
| `admin.login_limit` | `5` | 每个 IP 每个窗口通过速率限制器允许的登录尝试次数；管理后台路径在限制器出错时失败关闭 |
| `admin.login_window` | `300` | 登录限流窗口（秒） |
| `admin.totp_secret` | 空 | 可选的 base32 TOTP 密钥（RFC 6238，30 秒，6 位），解码后必须至少为 16 字节；已接受的时间步只能使用一次 |
| `admin.allowed_ips` | 空 | 管理后台 IP 允许列表；为空表示禁用，并在面板中显示警告 |
| `admin.reject_breached_passwords` | `false` | 管理员登录时可选启用 Have I Been Pwned k-匿名查询；需要 `ext-curl`，在提供商或缓存出错时失败开放 |

管理后台还需要环境中的 `DB_HOST`、`DB_USER`、`DB_PASS` 和 `DB_NAME`；不会回退到 `root`
或空密码。

失败的登录会在服务端计入 `php_shield_admin_login_attempts`（键为
`admin_login:<client IP>`，5 次失败 → 锁定 5 分钟）；会话锁作为纵深防御保留。
限制器或锁定存储出错时，`authenticate()` 会拒绝登录并记录这次故障，而不是悄悄失败开放。

管理后台和 `tools/reputation-worker.php` 只有在 `PHP_SHIELD_CONFIG` 的 `realpath()`
位于项目根目录或运维人员通过 `PHP_SHIELD_CONFIG_DIR` 指定的已批准目录内时，才会接受它。
无效的覆盖配置会被记录并拒绝（管理后台：HTTP 500；worker：退出码 2）。转发头规则另见
[反向代理](09-Reverse-Proxies.zh.md)。

## 生产环境形态的配置

`../config/production.php` 是一个预设：`mode = block`、`auto_migrate = false`、
`admin.cookie_secure = true`，并从环境读取 `trusted_proxies`、管理员密码哈希、TOTP 密钥和
允许列表：

```php
$config = require 'config/production.php';
```

等价的手动写法：

```php
$config = require 'config/default.php';

$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['rate_limiter'] = 'redis';
$config['trusted_ips'] = ['10.20.0.0/24'];          // your own network, nothing else
$config['trusted_proxies'] = ['10.0.0.5'];          // exactly the proxies in front of PHP
$config['ip_reputation'] = array_merge($config['ip_reputation'], [
    'enabled' => true,
]);
$config['admin']['password_hash'] = getenv('PHP_SHIELD_ADMIN_HASH');
$config['admin']['totp_secret'] = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');
$config['admin']['allowed_ips'] = ['10.20.0.0/24'];
```

密钥永远不要放在文件里：`api_key_env` 指定的是环境变量名，密码哈希则来自环境或位于
文档根目录之外的文件。
