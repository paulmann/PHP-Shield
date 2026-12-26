# 上线检查清单
[English](10-Production-Checklist.md) · [Русский](10-Production-Checklist.ru.md) · [Deutsch](10-Production-Checklist.de.md) · [Español](10-Production-Checklist.es.md) · **中文** · [हिन्दी](10-Production-Checklist.hi.md)

一份按顺序执行的部署清单，以避免意外。每一项都是这种模式在真实部署中出过的问题。

## 1. 先观察，再执行

- [ ] `mode = monitor`
- [ ] 首次运行使用 `auto_migrate = true`（或者自行执行 `../migrations/schema.sql`；`../config/production.php` 会把它设为 `false`）
- [ ] 管理后台显示实时统计
- [ ] `php_shield_incidents` 正在填充类型、严重级别、端点和字段

## 2. 根据真实流量调整

- [ ] 阅读一周的事件；禁用只会在自己的内容编辑人员身上触发的规则
- [ ] 把 `trusted_ips` 设为自己的网络和监控，不要更宽
- [ ] 把 `trusted_proxies` 设为 PHP 前面确切的代理
- [ ] 用伪造的 `X-Forwarded-For` 验证客户端地址（见
      [反向代理](09-Reverse-Proxies.zh.md)）

## 3. 加固存储

- [ ] `auto_migrate = false`——请求路径上不执行 DDL（`config/production.php` 会这样设置）
- [ ] 已执行 `migrations/schema.sql`（包括 `php_shield_admin_login_attempts`、`php_shield_totp_counters` 和 `php_shield_rate_counters`），并检查模式漂移（`tools/db-selftest.php`）
- [ ] 如果从 2.2.0 升级：已查看 `migrations/schema.sql` 中关于 V-11 IPv4 映射 IPv6 的说明
- [ ] 防护使用的数据库用户没有 `DROP`、`GRANT` 或 `FILE` 权限
- [ ] 已安排 `DatabaseRateLimiter::prune()` 和 `cleanup()`
- [ ] 当 `ip_reputation.enabled` 为 true 时，`tools/reputation-worker.php` 通过 cron 每分钟运行
      （异步模式）；`--status` 显示队列大小。请显式设置非空的 `DB_HOST`、`DB_USER`、`DB_PASS` 和
      `DB_NAME`——worker 没有 localhost/root/空密码回退
- [ ] 信誉队列已被排空：`SELECT COUNT(*) FROM php_shield_reputation_queue` 保持较小；
      如果 worker 停止，`ip_reputation.max_queue` 会限制它

## 4. 并发

- [ ] 如果不止一个 PHP worker 可以接收请求，设置 `rate_limiter = redis`
- [ ] Redis 无法从互联网访问
- [ ] 已测试 Redis 故障：请求仍必须通过（失败开放）并记录日志

## 5. 信誉

- [ ] 头几天设置 `ip_reputation.enabled = true`，并使用较高的 `block_score`（例如 90）
- [ ] 密钥放在环境中（`ABUSEIPDB_API_KEY`、`ABUSEIPDB_RU_API_KEY`），永远不要放进代码树
- [ ] `tools/live-abuseipdb.php` 应答一次，并且理解配额窗口
- [ ] 已配置第二个提供商作为回退

## 6. 管理后台

- [ ] 从环境设置 `admin.password_hash`；哈希为空会禁用登录
- [ ] 在环境中设置 `DB_HOST`、`DB_USER`、`DB_PASS` 和 `DB_NAME`——否则面板拒绝启动
- [ ] 仅使用 HTTPS，`cookie_secure` 根据 `$_SERVER['HTTPS']` 决定（或由 `config/production.php` 设为 `true`）
- [ ] 已填写 `admin.allowed_ips`（列表为空时面板会警告）
- [ ] 如果面板可以从受信任网络之外访问，配置 `admin.totp_secret`；它必须是解码后至少 16 字节的合法 base32（无效密钥会在启动时失败），并且已接受的验证码只能使用一次
- [ ] 自定义的外部配置通过 `PHP_SHIELD_CONFIG_DIR` 显式允许（`PHP_SHIELD_CONFIG` 必须留在项目或该目录内）
- [ ] 验证管理员登录限制器/锁定的失败关闭行为（状态不可用时返回 503），同时保持访客路径失败开放
- [ ] 可选配置 `geoip`（本地 CIDR,ISO CSV）、`rule_feed`（Ed25519 密钥 + `tools/rules-feed.php` cron + `cache_file`）以及只读恶意软件扫描（`tools/malware-scan.php`）
- [ ] 除非允许到 `api.pwnedpasswords.com` 的出站 HTTPS，否则关闭 `admin.reject_breached_passwords`；它在出错时失败开放
- [ ] 如果使用 `Support\WebAuthn` 实现通行密钥，只在已认证的管理员操作之后存储凭据，验证 origin/RP ID 并持久化签名计数器
- [ ] 在 Web 服务器层面限制路径（允许列表、VPN 或 HTTP 认证）
- [ ] 管理后台的配置文件中没有密钥（`/public/admin/config.php` 已被 git 忽略）
- [ ] 首次登录后检查管理员审计日志（`admin_*` 事件）

## 7. 请求头与响应

- [ ] 在请求早期调用 `SecurityHeaders::send()`
- [ ] 403/429 响应体符合客户端预期的 JSON 或 HTML——`inspect()` 会给你
      状态码、原因和详细说明字符串

## 8. 执行，然后观察

- [ ] 切换到 `mode = block`
- [ ] 观察一天的 403/429 比率；意外的尖峰是误报，不是胜利
- [ ] 把监控接入告警：事件率、封禁数量、信誉提供商错误
- [ ] 记录回滚方式：把一个配置键改回 `monitor`

## 回滚

```php
$config['mode'] = 'monitor';   // stop blocking immediately, keep observing
```

其他什么都不变：已经发出的封禁会保留到过期，如果需要也可以调用 `unblockIp()` 清除。
没有需要撤销的迁移。
