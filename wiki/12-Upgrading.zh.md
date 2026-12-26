# 升级指南
[English](12-Upgrading.md) · [Русский](12-Upgrading.ru.md) · [Deutsch](12-Upgrading.de.md) · [Español](12-Upgrading.es.md) · **中文** · [हिन्दी](12-Upgrading.hi.md)

## 从 2.2.1 升级到 3.0.0

3.0.0 是一个破坏性的运行时版本：**要求 PHP 8.5.14+**（`composer.json` 要求 `php >= 8.5.14`，CI 在 PHP 8.5.14 上运行）。PHP 8.1–8.5.13 的安装必须先升级。

1. 除 2.2.1 之外没有引入强制性的模式变更；如果尚未执行，请应用 `../migrations/schema.sql`。
2. 请检查新的可选配置块：`blocked_ranges`、`whitelisted_paths`、`crawler_verification`、`geoip`、`rule_feed` 和 `admin.reject_breached_passwords`。它们默认处于禁用/空状态。
3. `whitelisted_paths` 现在只匹配规范的 origin-form 路径；编码、点段、重复斜杠或格式错误的 URI 会继续经过载荷/请求头扫描。请重新检查现有条目。
4. `CurlTransport` 现在会解析并固定公网目标地址，禁用环境代理，要求 HTTPS 并验证请求头。不是 `CurlTransport` 的自定义出站传输应强制执行同等的 SSRF 规则。
5. 如果要使用签名的规则源，请设置 `rule_feed.public_key`/`url`/`cache_file`，并通过 cron 运行 `php tools/rules-feed.php`；请求路径只验证缓存文件。
6. 如果要使用 GeoIP 国家封禁，请提供 `CIDR,ISO3166` 行的 CSV 并启用 `geoip`；未知国家按失败开放处理。
7. `Support\WebAuthn` 和 `tools/malware-scan.php` 是增量组件，不会改变现有管理后台的登录行为。

## 从 2.2.0 升级到 2.2.1

2.2.1 是一个向后兼容的安全版本；包含所有 V-01…V-14 审计修复。

1. 当 `auto_migrate = false` 时，应用 `../migrations/schema.sql`：它会新增
   `php_shield_admin_login_attempts`（服务端管理员锁定）和 `php_shield_totp_counters`
   （一次性 TOTP 时间步）。`php_shield_rate_counters` 不需要 DDL 变更；限制器现在
   每个键/窗口桶写入一行，旧行会被忽略并按常规清理。worker 现在需要显式且非空的
   `DB_HOST`、`DB_USER`、`DB_PASS`、`DB_NAME`。
2. 以 IPv4 映射 IPv6 写法（`::ffff:1.2.3.4`）记录的现有封禁不再匹配新的规范化键
   `1.2.3.4`。请用 `../migrations/schema.sql` 中的 SELECT 检查活动行，并把它们合并/重新
   添加到点分 IPv4 键下；历史事件可以保持原样。
3. 检查 `trusted_ips`：无效条目、裸 `0.0.0.0`/`::` 和 `/0` 范围现在会抛出
   `ConfigurationException`。`trusted_proxies` 在 2.2 中已经强制执行这一点。
4. `inspect()` 的调用方现在默认得到 `findings => ['security_policy_violation']`，而不是
   规则名称。只有当调用方依赖旧名称时才设置 `'expose_findings' => true`；事件日志始终
   包含详细的规则名称。
5. 如果 `PHP_SHIELD_CONFIG` 指向项目外部，请把 `PHP_SHIELD_CONFIG_DIR` 设为其允许的
   目录，或把它移到项目内部。无效的覆盖配置会被拒绝（管理后台 500，worker 2）。
6. `admin.totp_secret` 会在构造时验证（合法 base32，解码后 ≥16 字节）。管理员登录
   失败现在也会持久化到服务端（在会话丢失后仍然有效），TOTP 验证码只能使用一次，
   登录限制器/锁定不可用时会以 503 拒绝登录。请为这条有意失败关闭的管理后台路径配置
   监控；访客请求仍然失败开放。
7. 速率限制现在使用加权双桶滑动窗口（MySQL 桶行；Redis 原子 Lua 哈希）。旧版本的
   Redis 字符串键会在首次使用时被丢弃。不需要修改配置。

## 从 2.1 升级到 2.2

2.2 向后兼容；不需要破坏 API。

1. 应用 `../migrations/schema.sql`：数据库限制器现在使用 `php_shield_rate_counters`
   （固定窗口原子计数器）。2.1 的表 `php_shield_rate_limit` 不再写入，在确认新表
   就位后可以删除。如果 `auto_migrate` 为 `true`，新表会自动创建。
2. `public/admin/index.php` 现在要求环境中存在 `DB_HOST`、`DB_USER`、`DB_PASS` 和
   `DB_NAME`——`root`/空密码回退已经移除。
3. 可选：设置 `admin.allowed_ips`、`admin.totp_secret`，并检查 `admin.login_limit` /
   `admin.login_window`；预设可参考 `../config/production.php`。
4. 检测现在会扫描参数名称、原始请求体/JSON（`scan_raw_body`）、额外请求头
   （`scan_headers`），并对载荷最多解码三次；如果你的流量包含不寻常的 JSON 或请求头，
   请先在 `monitor` 模式下运行一天，必要时调整 `scan_headers`。
5. `trusted_proxies` 现在会以 `ConfigurationException` 拒绝无效 CIDR 和全匹配范围
   （`0.0.0.0/0`、`::/0`）；部署前请修正任何此类条目。

## 从 SecurityMiddleware 1.x 升级

2.0 是一次有意的破坏性变更。包名改变了，决策引擎移到了自己的类中，状态类不再具有
检测能力。除最后一项外，下面的内容都是机械替换。

## 变更内容

| 1.x | 2.0 |
|---|---|
| 包 `deynekin/security-middleware` | 包 `paulmann/php-shield`，命名空间 `Deynekin\PhpShield\` |
| `SecurityMiddleware::isRequestAllowed()` 负责决策 | `Middleware\Shield::inspect()` 负责决策；`isRequestAllowed()` 保留为布尔门面 |
| 一个类同时检测和存储 | `Shield` 检测，`SecurityMiddleware` 存储（ADR-005） |
| `ShieldFactory::create()` 返回中间件 | 返回 `Shield`；`createWithComponents()` 不需要 MySQL |
| 高分使用固定封禁时长 | 基于严重级别的时长 |
| `BlockStoreInterface::block($ip, $reason)` | `block($ip, $reason, $severity)`；`countIncidents()` 和 `getRecentIncidents()` 是必需的 |
| 默认 `mode` 为 `block`，`trusted_ips` 覆盖私有范围 | 默认 `monitor`，仅环回地址 |
| — | AbuseIPDB.com / AbuseIPDB.ru 信誉 |

## 迁移入口点

```php
// 1.x
$middleware = new SecurityMiddleware($config, $mysqli);
if (!$middleware->isRequestAllowed($_POST, $_SERVER)) {
    http_response_code(403);
    exit;
}
```

```php
// 2.0
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_POST + $_GET, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}
```

如果你只需要布尔结果，`$shield->isRequestAllowed($request, $server)` 仍然存在——但你会
失去原因，而用户抱怨时恰恰需要它。

## 迁移状态调用

```php
// 1.x
$middleware->blockIp($ip, 'scanner');
// 2.0
$shield->middleware()->blockIp($ip, 'scanner', SecurityMiddleware::SEVERITY_HIGH);
```

`recordIncident()`、`recordFailedAttempt()`、`activeBlocks()`、`stats()` 和 `cleanup()` 原样
移到了状态对象上。严重级别常量位于 `Middleware\SecurityMiddleware`
（`SEVERITY_LOW`、`SEVERITY_MEDIUM`、`SEVERITY_HIGH`、`SEVERITY_CRITICAL`）。

## 迁移自定义存储

实现新的签名以及两个必需的事件方法：

```php
public function block(string $ip, string $reason, string $severity = 'medium'): void;
public function countIncidents(string $ip, int $seconds): int;
public function getRecentIncidents(int $limit): array;
```

可选能力仍然是可选的：`FailedAttemptStoreInterface` 和 `MaintenanceStoreInterface`。
只实现 `BlockStoreInterface` 的存储仍然可用——只是计数器和清理功能不可用。

## 模式迁移

`auto_migrate` 会添加 `severity` 列和两张新表。在生产环境中，请应用
`../migrations/schema.sql` 并保持 `auto_migrate = false`。运行时 DDL 与模式文件之间的
漂移（F-15）已经修复，因此两条路径会生成同一组数据表。

## 需要有意更改的一件事

默认模式现在是 `monitor`，并且 `trusted_ips` 不再豁免私有范围。依赖旧默认值的部署会
看起来“停止封禁”了：

1. 先在 `monitor` 模式下运行几天并阅读事件日志；
2. 把 `trusted_ips` 设为真正信任的网络——不要更宽；
3. 切换到 `block`。

这才是预期的顺序：1.x 的默认值要么封禁真实用户，要么豁免整个网络，两者都是缺陷而
不是特性。
