# 管理后台
[English](08-Admin-Dashboard.md) · [Русский](08-Admin-Dashboard.ru.md) · [Deutsch](08-Admin-Dashboard.de.md) · [Español](08-Admin-Dashboard.es.md) · **中文** · [हिन्दी](08-Admin-Dashboard.hi.md)

`public/admin/index.php` 是一个单文件面板，基于应用使用的同一套状态 API 构建。

它显示：

- 统计信息：按类型和严重级别划分的事件、地址排行、当前生效的封禁数量；
- 当前生效的封禁，并可以手动封禁和解封；
- 生效中的配置，其中的密码、令牌和密钥已打码。

## 安全模型

| 控制项 | 行为 |
|---|---|
| 身份认证 | `admin.username` 加 `admin.password_hash`；哈希为空会完全禁用登录 |
| 泄露密码检查 | 可选的 Have I Been Pwned k-匿名查询（`admin.reject_breached_passwords`）；默认禁用，在提供商和缓存出错时失败开放 |
| 两步验证 | 配置后会强制校验可选的 TOTP（`admin.totp_secret`，RFC 6238，30 秒，6 位）；密钥必须是解码后至少 16 字节的合法 base32，每个时间步通过 `php_shield_totp_counters` 只能使用一次 |
| 登录限流 | 通过速率限制器按 IP 限流（`admin.login_limit` / `admin.login_window`，每 300 秒 5 次尝试），管理员登录路径采用失败关闭；此外还有 `php_shield_admin_login_attempts` 中的服务端持久化锁定（5 次失败 → 5 分钟，在丢失 Cookie 后仍然有效）以及作为纵深防御的会话锁定 |
| 会话 | 登录时重新生成会话 ID，启用严格会话模式，空闲超时为 `admin.session_timeout`（1 小时） |
| Cookie | `HttpOnly`，默认 `SameSite=Strict`，HTTPS 下为 `Secure` |
| CSRF | 每个 POST（包括登录）都携带按会话生成的令牌，并在每次成功改变状态后轮换 |
| 审计日志 | 登录成功/失败、退出、封禁和解封都会以 `admin_*` 事件记录，包含客户端 IP，并显示在面板中 |
| 数据库凭据 | `DB_HOST`、`DB_USER`、`DB_PASS`、`DB_NAME` 必须从环境读取；不会回退到 `root` 或空密码 |
| IP 允许列表 | `admin.allowed_ips`；为空表示禁用，面板会显示警告 |
| 输出 | 配置转储在渲染前会对凭据打码；事件上下文会进行 HTML 转义 |

打码后的转储并不意味着可以把密钥放进配置文件：请从环境读取密钥，并让管理后台的
配置文件保持在版本控制之外（`.gitignore` 已经排除了 `/public/admin/config.php`）。

## 启用

```bash
php -r "echo password_hash(getenv('PHP_SHIELD_ADMIN_PASSWORD'), PASSWORD_DEFAULT), PHP_EOL;"
```

```php
$config['admin'] = [
    'enabled' => true,
    'username' => 'admin',
    'password_hash' => getenv('PHP_SHIELD_ADMIN_HASH'),
    'session_timeout' => 3600,
    'cookie_samesite' => 'Strict',
    'cookie_secure' => null,          // null = decide from $_SERVER['HTTPS']
    'login_limit' => 5,               // IP login attempts per window
    'login_window' => 300,            // seconds
    'totp_secret' => '',              // optional base32 TOTP secret
    'reject_breached_passwords' => false, // optional HIBP k-anonymity check on login
    'allowed_ips' => [],              // empty = no IP restriction (default, warning shown)
];
```

`public/admin/index.php` 从环境读取 `DB_HOST`、`DB_USER`、`DB_PASS` 和 `DB_NAME`；
只要其中任何一个缺失或为空，它就拒绝启动（HTTP 500）。`config/production.php` 读取
`PHP_SHIELD_ADMIN_HASH`、`PHP_SHIELD_ADMIN_TOTP_SECRET` 和 `PHP_SHIELD_ADMIN_ALLOWED_IPS`。
可选的 `PHP_SHIELD_CONFIG` 覆盖路径必须解析到项目根目录（或
`PHP_SHIELD_CONFIG_DIR`）内部；否则面板会记录拒绝原因并返回 500。当登录限制器或
持久化认证存储失败时，登录会以 503 被拒绝并记录日志；访客流量仍遵循单独的失败开放约定。

## 两步验证

把 `admin.totp_secret` 设为认证器应用的 base32 密钥（解码后至少 16 字节）。这样登录表单
会要求输入 6 位验证码；错误、缺失或重放的验证码会导致登录失败，并计入锁定次数。
每个密钥都会存储最高已接受的时间步，因此被截获的验证码即使在容差窗口内、即使在新的
会话中也不能再次使用；下一个窗口的验证码则可以使用。无效的 base32 或过短的密钥会在
构造时抛出 `ConfigurationException`。把密钥留空即可禁用两步验证。

## IP 允许列表

这道门**默认关闭**：空的 `admin.allowed_ips` 允许所有人访问登录表单，而登录仍然需要
密码哈希；列表为空时面板会显示警告。填写列表后，面板会对其他任何地址返回 `403`——
在管理后台建立数据库连接之前。条目会被立即验证；无效 CIDR 会抛出
`ConfigurationException`。

```php
'allowed_ips' => [
    '203.0.113.0/24',   // office network
    '198.51.100.7',     // jump host (/32)
    '2001:db8::/32',    // IPv6
],
```

- IPv4 和 IPv6 CIDR 都接受；裸地址表示 `/32`；
- 也可以使用单个字符串（`'203.0.113.0/24, 198.51.100.7'`），适合由环境驱动的配置；
- 位于代理之后时，把代理加入 `trusted_proxies`——这道门会使用与防护相同的规则解析
  客户端地址，并且会故意忽略不受信任的 `X-Forwarded-For`；
- 无法访问的面板比受限的面板更糟糕：启用列表之前先记住应急通道（Web 服务器认证或
  VPN），并从确实在列表中的网络进行验证。

不打开浏览器快速检查：

```php
$access = new Deynekin\PhpShield\Admin\AdminAccess($config);
$access->allows('203.0.113.9');   // true
```

只通过 HTTPS 提供它，并在 Web 服务器层面也限制该路径：IP 允许列表、VPN 或 HTTP
认证。表单的安全性只取决于密码，而密码是攻击者与“永久封禁”按钮之间唯一的屏障。

## 操作

- **误报后解封。** 在当前生效的封禁中找到该地址，解封它，然后调整触发封禁的规则
  （见[检测规则](03-Detection-Rules.zh.md)）。
- **永久封禁用于复核，而不是条件反射。** 先检查事件日志：同一地址反复出现大量低严重
  级别命中，说明它是扫描器；来自客户网络的单条命中通常是误报。
- **配置视图是诊断工具。** 如果管理后台显示 `mode = monitor`，而你原本期望它执行封禁，
  那么实际部署的配置并不是你以为的那份。

## 审计日志

管理员操作会写入 `admin_login_success`、`admin_login_failed`、`admin_logout`、`admin_block` 和
`admin_unblock` 事件（上下文中包含 `client_ip`）；面板会列出最新的 20 条。失败登录记录
会按地址限流，因此暴力破解尝试无法淹没事件日志。

## 有意不包含的功能

- 多用户账户和角色——管理后台是单运维人员工具；
- 在浏览器中编辑配置——一个重写安全配置的 Web 表单本身就是提权面；
- 签发 API 令牌——请把状态 API 集成到你自己的管理工具中。
