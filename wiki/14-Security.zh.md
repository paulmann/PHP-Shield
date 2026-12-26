# 安全
[English](14-Security.md) · [Русский](14-Security.ru.md) · [Deutsch](14-Security.de.md) · [Español](14-Security.es.md) · **中文** · [हिन्दी](14-Security.hi.md)

## 本库的承诺

- 受信任地址永远不会被封禁，也永远不会被计数。
- 单次检测永远不会产生永久封禁。
- 基础设施故障（数据库、Redis、信誉 API）永远不会在请求路径上阻断访客；
  它们会被记录到日志中。管理员登录是有意的失败关闭例外：登录限制器或持久化锁定存储
  不可用时会拒绝登录（HTTP 503）并记录日志。
- 密钥永远不会写入日志，也不会由管理后台渲染；事件上下文会被脱敏，管理员操作会以
  `admin_*` 记录写入事件日志。
- 管理员登录按 IP 限流，并带有服务端失败计数器（外加作为纵深防御的会话锁定）；状态改变后
  CSRF 令牌会轮换；配置后强制启用可选的 TOTP 两步验证；已接受的 TOTP 时间步只能使用一次。

这些是检验改动的不可变条件。`ShieldTest`、`SecurityMiddlewareTest` 和
`AdminDashboardTest` 将它们固化下来。

## 报告漏洞

不要公开提交 issue。请使用本仓库的 GitHub 私密报告渠道
（<https://github.com/paulmann/PHP-Shield/security/advisories/new>），并包含：

- 受影响的版本、复现方式（请求载荷或配置）、观察到的行为与预期行为，以及该问题是否
  可被远程利用；
- 初始答复会在三个工作日内给出。

在发布细节之前，请留出合理的时间窗口以便发布修复。除非你愿意保持匿名，否则会在
`CHANGELOG.md` 中致谢。完整政策：
[SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)。

## 2.0.0 审查一览表

| ID | 严重级别 | 发现 | 状态 |
|---|---|---|---|
| F-01 | 高 | `X-Forwarded-For` 从左侧读取：客户端可以自选地址，并匹配 `trusted_ips` 后绕过所有检查 | 已修复 |
| F-02 | 高 | 管理后台：封禁/解封/退出没有 CSRF 令牌，没有登录限流，会话 ID 不重新生成，Cookie 缺少 `SameSite`/`HttpOnly` | 已修复 |
| F-03 | 高 | 管理后台渲染了整个配置，包括密码哈希和 Redis 密码 | 已修复 |
| F-04 | 中 | 对攻击者控制的上下文调用 `json_encode(..., JSON_THROW_ON_ERROR)`：一个无效 UTF-8 字节就会在威胁处理中抛出异常 | 已修复 |
| F-05 | 中 | `mysqli_result` 未经检查直接使用——在 `false` 上调用 `fetch_assoc()` 是致命错误 | 已修复 |
| F-06 | 中 | `CREATE TABLE IF NOT EXISTS` 在每个请求上运行（构造函数 DDL） | 已修复（`auto_migrate`，生产环境默认关闭） |
| F-07 | 中 | 百分号编码的载荷在匹配前没有解码；`REQUEST_URI` 从未被扫描 | 已修复 |
| F-08 | 中 | 默认模式为 `block`；默认 `trusted_ips` 豁免所有私有范围 | 已修复 |
| F-09 | 中 | 超出速率限制会封禁一小时，在 NAT 后面造成自伤式拒绝服务 | 已修复（300 秒） |
| F-10 | 中 | 未知 `mode` 会悄悄禁用封禁；类型被盲目转换 | 已修复（`Support\Config` 抛出异常） |
| F-11 | 低 | 封禁过期使用 PHP 时钟，却与 MySQL 的 `NOW()` 比较——新封禁会立即过期 | 已修复（数据库时钟） |
| F-12 | 低 | `SecurityHeaders` 中没有验证请求头名称/值（响应拆分） | 已修复 |
| F-13 | 低 | `PayloadRedactor` 中的递归没有上限 | 已修复 |
| F-14 | 低 | 反引号模式会匹配正文中的任意内联代码 | 已修复 |
| F-15 | 低 | `migrations/schema.sql` 与运行时 DDL 发生漂移 | 已修复 |
| F-16 | 低 | `src/Admin` 被排除在 PHPStan 之外——逻辑最多的文件反而检查最少 | 已修复 |
| F-17 | 信息 | `Location` 响应头中的 `PHP_SELF`；`@new mysqli` 在 PHP ≥ 8.1 上会抛出异常而不是返回 | 已修复 |

十七项全部关闭，每个已修复缺陷都有回归测试。完整审查（包含验证表和实测数据）见
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)。

## 2.2.0 审查一览表

| ID | 严重级别 | 发现 | 状态 |
|---|---|---|---|
| S-01 | 高 | 签名规则可被 SQL 注释、版本化注释、时间函数、`CHAR()`/`CONCAT()`、`on*` 处理器、`data:`/`srcdoc`、编码穿越和流包装器绕过 | 已修复（扩展规则 + 对抗性测试） |
| S-02 | 高 | 管理员登录跳过 CSRF 验证；封禁/解封后 CSRF 令牌不轮换 | 已修复 |
| S-03 | 高 | 管理员数据库凭据回退到 `root`/空密码 | 已修复（要求所有 `DB_*` 变量） |
| S-04 | 高 | 管理员登录限流仅基于会话；没有管理员审计日志；没有两步验证选项 | 已修复（IP 速率限制、`admin_*` 日志、可选 TOTP） |
| S-05 | 中 | 双重/三重 URL 编码和 HTML 实体可以绕过检测；参数名称、原始请求体/JSON 和额外请求头未被扫描 | 已修复 |
| S-06 | 中 | `challenge_threshold` 在 `challenge` 模式下被忽略 | 已修复 |
| S-07 | 中 | `trusted_proxies` 接受 `0.0.0.0/0`/`::/0` 和无效 CIDR——配置错误时可完全伪造客户端 IP | 已修复（`ConfigurationException`） |
| S-08 | 中 | monitor/flag 命中可能刷爆事件日志 | 已修复（`incident_throttle_seconds`、数组上限） |
| S-09 | 中 | 信誉队列可能无限增长 | 已修复（`ip_reputation.max_queue`） |
| S-10 | 中 | `DatabaseRateLimiter` 每个请求插入一行；先读后插不是原子的 | 已修复（固定窗口原子计数器表） |
| S-11 | 中 | 管理后台允许列表默认关闭且没有警告 | 已修复（面板警告、生产预设） |
| S-12 | 中 | 管理后台无视 `auto_migrate` 运行 DDL；没有生产预设 | 已修复 |
| S-13 | 低 | 时长为 `0`/`null` 的临时封禁变成永久封禁 | 已修复 |
| S-14 | 低 | `PayloadRedactor` 漏掉了若干敏感键形态 | 已修复 |
| S-15 | 低 | 管理员 `Location` 响应头使用未经清理的 `REQUEST_URI`；没有严格会话模式 | 已修复 |

十五项全部关闭，并由回归测试覆盖。

## 2.2.1 外部审计一览表

| ID | 严重级别 | 发现 | 状态 |
|---|---|---|---|
| V-01 | 高 | 格式错误的转发跳点被跳过；事件缺少原始对端地址 | 已修复：严格的从右向左遍历并以 `REMOTE_ADDR` 回退；事件上下文包含 `client_ip` 和 `remote_addr` |
| V-02 | 高 | 管理员暴力破解锁定保存在攻击者的会话中；限制器失败开放 | 已修复：持久化的 `php_shield_admin_login_attempts` 锁定；管理员登录使用失败关闭的严格限制器（503 + 日志）；保留会话锁定 |
| V-03 | 高 | 容差窗口内重放的 TOTP 验证码会被接受 | 已修复：在 `php_shield_totp_counters` 中按密钥原子记录最高时间步（会话回退）；相同验证码被拒绝，下一个时间步被接受 |
| V-04 | 中 | `X-Real-IP` 的优先级没有固定 / 代理覆盖规则不明确 | 已修复：仅在 XFF 缺失时使用；测试和文档固定了非代理/存在 XFF 的情况；覆盖 `X-Real-IP` |
| V-05 | 中 | `PHP_SHIELD_CONFIG` 可以加载任意 PHP 文件 | 已修复：`ConfigPath` 要求 `realpath()` 位于项目根目录或 `PHP_SHIELD_CONFIG_DIR` 内；无效覆盖会被拒绝并记录日志 |
| V-06 | 中 | 无效 TOTP 密钥静默失败 | 已修复：除非是解码后 ≥16 字节的合法 base32，否则抛出 `ConfigurationException` |
| V-07 | 中 | 解码候选可能没有字节预算地增长 | 已修复：输入四倍总字节预算 + 24 步上限，不生成重复或仅含 NUL 的分支 |
| V-08 | 低 | 面向调用方的 `findings` 暴露规则名称 | 已修复：默认返回通用 `security_policy_violation`；`expose_findings = true` 恢复名称；日志保留详细信息 |
| V-09 | 低 | 回溯型 `CASE WHEN … THEN` SQL 正则 | 已修复：使用强占式间隔，不发生回溯；包含长尾和匹配测试 |
| V-10 | 低 | 超大请求体在截断之前就被读取 | 已修复：声明的 `Content-Length` 超过扫描上限时跳过 `php://input` |
| V-11 | 低 | IPv4 映射的 IPv6 使用不同的存储键 | 已修复：规范化的 `inet_ntop(inet_pton())`；`::ffff:1.2.3.4` → `1.2.3.4`；`migrations/schema.sql` 中有迁移说明 |
| V-12 | 低 | 固定窗口允许边界突发；Redis 递增/过期不是原子的 | 已修复：加权滑动窗口、按窗口的 MySQL 桶以及原子 Redis Lua 哈希更新 |
| V-13 | 低 | 信誉 worker 回退到 root/空密码默认值 | 已修复：要求显式非空的 `DB_HOST`、`DB_USER`、`DB_PASS`、`DB_NAME`；缺失变量时退出码为 2 |
| V-14 | 信息 | `trusted_ips` 接受未指定地址和 `/0` 条目 | 已修复：立即验证，对无效/未指定/全匹配抛出 `ConfigurationException` |

十四项全部关闭并配有回归测试；完整表格和验证命令见
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)。

## Wordfence / iya.ru 对齐补充（3.0.0）

- **检测：**八条新规则（`xxe`、`ssti`、`nosql_injection`、`deserialization`、
  `webshell`、`header_injection`、`ssrf`、`probe_path`）填补了在 Wordfence WAF
  类别以及 iya.ru `ThreatDetection`/旧版 `HackDetection` 中发现的空白。
- **访问控制：**`blocked_ranges` 支持精确、CIDR、通配符和线性 IP 范围；
  `whitelisted_paths` 为明确列出的 URL 跳过扫描，但不禁用速率限制、封禁或信誉。
- **爬虫验证：**`Ip\CrawlerVerifier` 通过 FCrDNS 检查声称是搜索引擎爬虫的请求并缓存
  结果；伪造的爬虫 User-Agent 会被记录或封禁。
- **登录加固：**可选的 HIBP 泄露密码检查、`Support\PasswordPolicy`、
  `Support\PasswordHasher`（Argon2id），以及现有的 TOTP 重放保护和持久化锁定。
- **出站保护：**`Ip\SsrfGuard` 拒绝私有/环回/元数据目标，并由 `CurlTransport` 强制执行。
- **恶意软件扫描：**`Scanner\MalwareScanner` 和 `tools/malware-scan.php` 在不修改文件的
  情况下检测应用目录中的 webshell 特征和混淆执行。
- **GeoIP 国家封禁：**`GeoIp\CsvCountryResolver`，配合 `geoip.blocked_countries` / `allowed_countries`；未知国家按失败开放处理。
- **WebAuthn/通行密钥：**`Support\WebAuthn` 使用 challenge、origin、RP ID 和签名计数器
  检查来验证 ES256/RS256 注册和断言（有意不验证认证声明）。
- **签名外部规则源：**`Detection\RuleFeed` 在请求路径上验证来自 `rule_feed.cache_file`
  的 Ed25519 信封；`tools/rules-feed.php` 执行网络刷新。
- **运行时：**要求 PHP 8.5.14+；PHPStan 2.2+ 和 CI 在 PHP 8.5.14 上运行。

### 3.0.0 审计发现

| ID | 严重级别 | 发现 | 状态 |
|---|---|---|---|
| W-01 | 高 | `whitelisted_paths` 可能匹配非规范、编码或含点段的 URI（格式错误的 URI 会回退到 `/`），从而跳过扫描 | 已修复：`PathMatcher::matchesRequestUri()` 拒绝 `%`、`..`、`//`、反斜杠、控制字符和非 origin-form URI；新增回归测试 |
| W-02 | 中 | `CurlTransport` 在检查时验证 DNS，随后又让 cURL 重新解析（DNS 重绑定），并且遵守环境代理 | 已修复：`SsrfGuard::resolveSafeUrl()` 返回检查过的公网地址；`CurlTransport` 用 `CURLOPT_RESOLVE` 固定它们，禁用代理并要求 HTTPS |
| W-03 | 中 | 请求头名称/值未经 CRLF 验证就直接拼接 | 已修复：`CurlTransport` 在发送前拒绝无效的请求头名称以及 CR/LF/NUL 值 |
| W-04 | 低 | HIBP 缓存异常可能破坏管理员登录，而不是失败开放 | 已修复：`BreachedPasswordChecker` 捕获缓存 `Throwable`，仍返回提供商答复 |
| W-05 | 低 | PHP 8.5 弃用 `curl_close()` 并发出弃用警告 | 已修复：移除这个无操作调用 |

五项全部关闭并配有单元测试；详情见 `docs/security-review.md`。

### 3.0.1 深度审计发现

| ID | 严重级别 | 发现 | 状态 |
|---|---|---|---|
| D-01 | 严重 | 管理后台中未认证的 `block`/`unblock` POST 操作在身份认证之前通过了 CSRF 验证 | 已修复：`index.php` 和 `AdminDashboard::blockIp()`/`unblockIp()` 中要求身份认证 |
| D-02 | 高 | `REQUEST_URI` 可能产生外部或含点段的 `Location` 重定向 | 已修复：`safeRedirectPath()` 拒绝协议相对、反斜杠、控制字符、编码分隔符/点以及 `..` 目标 |
| D-03 | 高 | 命令注入子 shell 正则可能在精心构造的输入上二次回溯 | 已修复：限制子 shell/反引号/`${IFS}` 的量词，新增回归计时测试 |
| D-04 | 高 | GeoIP/爬虫检查在速率限制之前运行；block 模式的 GeoIP 请求可能刷爆事件日志 | 已修复：速率限制先运行；所有模式下都会对日志写入限流 |
| D-05 | 中 | `challenge` 模式会因不良信誉和可疑 User-Agent 命中创建封禁 | 已修复：两者都返回 `403 challenge_required` 而不封禁 |
| D-06 | 中 | WebAuthn CBOR 递归、超大载荷、缺少 UP 标志和弱 RSA 密钥 | 已修复：深度/大小限制，注册时要求 `UP+AT`，RSA >= 2048 位 |
| D-07 | 中 | NUL 字节会完全跳过恶意软件扫描 | 已修复：扫描前去除 NUL 字节 |
| D-08 | 中 | 嵌套配置访问器在存在但类型错误的值上静默返回默认值 | 已修复：类型错误时抛出 `ConfigurationException` |
| D-09 | 中 | 信誉缓存/队列异常从 `lookup()` 逃逸到请求路径 | 已修复：`lookup()` 捕获 `Throwable`，记录日志并返回 `null` |
| D-10 | 低 | `PayloadRedactor` 中的 camelCase 卡片键和 `...[truncated]` 后缀绕过 | 已修复：增加敏感词/子串并重新检查长度 |
| D-11 | 中 | 每个请求都重新解析 GeoIP CSV 并重新验证规则源 | 已修复：按路径/mtime/大小建立的进程内有界缓存；构造时检查 sodium |
| D-12 | 低 | 非规范精确 IPv6 范围无法匹配规范地址 | 已修复：精确范围会被规范化 |
| D-13 | 低 | `admin.allowed_ips` 接受全匹配/未指定地址 | 已修复：这些条目会抛出 `ConfigurationException` |

十三项全部关闭并配有回归测试；验证在 PHP 8.5.14 上运行（296 个测试，816 个断言，
PHPStan 最高级别 0 错误，编码规范检查通过）。WebAuthn 认证声明仍按下面残余风险 15
所述有意不验证。

## 残余风险——部署前请阅读

1. **签名检测不是 WAF。** 混淆但语法合法的载荷仍然可以通过；2.2 扩展了模式和解码
   深度，但没有把本库变成解析器。预处理语句和输出编码仍然是第一位的；本库是注意到
   噪音的那一层。
2. **信誉是参考性的。** 低于 `block_score` 时什么都不会被阻断，这是设计使然——第三方
   数据库中的糟糕条目不能把访客锁在门外。
3. **失败开放是一种权衡**（ADR-006）。数据库故障期间不会记录新的封禁，因此故障期间
   开始的攻击不会被记住。
4. **AbuseIPDB.ru 通过契约而不是实时调用验证。** 该主机在 2026-11-07 没有应答；解析器、
   URL、`Key:` 请求头以及 401/422/429 处理都由测试夹具覆盖。服务恢复后请重新运行
   `tools/live-abuseipdb.php <ip> --provider=ru`。
5. **Redis 故障时访客流量返回“允许”。** 已记录；管理员登录路径使用严格能力并改为
   失败关闭。
6. **两个速率限制器都使用加权双桶近似**并配合后续读取，而不是精确的逐请求时间戳日志。
   它消除了边界处的完全翻倍；需要原子多 worker 精度时请使用 Redis。
7. **`scan_raw_body` 只在 Web SAPI 中读取 `php://input`**（或调用方把请求体作为
   `inspect()` 的第五个参数传入时）；`max_body_scan_bytes` 会截断过长的请求体。
8. **TOTP 两步验证和 IP 允许列表是可选的。** 当 `admin.allowed_ips` 为空时面板会警告，
   并且只在配置了 `admin.totp_secret` 时强制 TOTP；生产环境中两者都要设置。
9. **管理员认证是失败关闭的。** 如果速率限制器、管理员锁定存储或 TOTP 重放存储不可达，
   登录会被拒绝并记录日志。保持模式迁移到位并监控 503 路径；访客流量仍遵循 ADR-006
   的失败开放约定。
10. **当 `crawler_verification.enabled` 为 true 时，爬虫验证会执行 DNS 查询**；除非
    需要 FCrDNS 检查，否则保持关闭，并相应设置 `crawler_verification.cache_ttl`。
11. **`whitelisted_paths` 会为这些路径禁用载荷/请求头扫描。** 保持列表最小化，永远不要
    把接受用户输入但缺少应用层验证的路径加入白名单。
12. **恶意软件扫描器基于签名**（和 Wordfence 的本地签名一样，它只是一层，不是保证）；
    在删除或重写文件之前请手动审查发现。
13. **GeoIP 国家封禁信任本地 CSV 数据库。** 保持文件更新、受限且只读；缺失或过期的
    文件可能放行或拒绝错误的国家。未知国家按失败开放处理。
14. **外部规则源必须签名。** 把 Ed25519 私钥当作生产密钥材料；配置中只能放公钥，
    并且缓存文件不能对 Web 用户可写。
15. **WebAuthn 认证声明不会验证。** 注册必须要求已认证的管理员操作，凭据和签名计数器
    必须存储在服务端，并且 origin/RP ID 必须与站点匹配。
16. **固定 SSRF 检查结果的传输只支持直连。** `CurlTransport` 禁用环境代理；需要出站代理
    的部署应提供带有同等检查的自定义 `HttpTransportInterface`。

## 加固部署

[上线检查清单](10-Production-Checklist.zh.md)是本页的操作版本。最重要的三项：

- 保持 `trusted_ips` 和 `trusted_proxies` 最小化，并用伪造的请求头进行验证；
- 把密钥放在环境中，永远不要放在代码树中——也永远不要放进管理后台的配置文件；
- 把管理后台放在 Web 服务器自身的访问控制之后，而不仅仅依赖它的密码。
