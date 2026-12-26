# 其他保护层
[English](16-Additional-Protections.md) · [Русский](16-Additional-Protections.ru.md) · [Deutsch](16-Additional-Protections.de.md) · [Español](16-Additional-Protections.es.md) · **中文** · [हिन्दी](16-Additional-Protections.hi.md)

需要 PHP 8.5.14+。这些层是对请求防火墙的补充，除非另有说明，默认禁用。

## GeoIP 国家封禁

`GeoIp\CsvCountryResolver` 读取 `CIDR,ISO3166` 行的 UTF-8 CSV（允许表头；例如 MaxMind GeoLite2 Country 数据的规范化导出），并对 IPv4 和 IPv6 执行二分查找。解析后的范围会按路径、mtime 和大小缓存在进程内，因此同一 worker 上重复调用 `ShieldFactory::create()` 不会重新解析数据库。

```php
$config['geoip'] = [
    'enabled' => true,
    'database_path' => '/etc/php-shield/geoip.csv',
    'blocked_countries' => ['RU'],
    'allowed_countries' => [], // when non-empty, only these countries pass
];
```

`Shield::inspect()` 会在当前生效的封禁之后、爬虫/失败尝试检查之前检查解析出的国家。在 `monitor` 模式下，事件每个窗口记录一次；`challenge` 返回 `403 challenge_required`；`block` 返回 `403 country_blocked`。未知地址和国家按失败开放处理。CSV 格式有意保持简单，请求路径上不进行网络查询。

## FCrDNS 爬虫验证

`crawler_verification.enabled` 会通过前向确认的反向 DNS 验证声称是 Googlebot、Bingbot、YandexBot、Baidu、DuckDuckBot、Applebot 以及社交预览爬虫的 User-Agent。结果会缓存在信誉缓存中 `crawler_verification.cache_ttl` 秒。由于它会在请求路径上增加 DNS 查询，默认禁用。

## 签名外部规则源

`Detection\RuleFeed` 使用 Ed25519 签名的 JSON 信封：

```json
{
  "payload": "base64url(JSON payload)",
  "signature": "base64url(Ed25519 signature over payload bytes)"
}
```

解码后的载荷是 `{"rules":[{"name":"custom_rule","pattern":"/regex/i","category":"custom","score":80,"description":"..."}]}`。名称、PCRE 模式、类别、分值（1–100）、描述和 `max_rules` 都会被验证。请求路径只读取并验证 `rule_feed.cache_file`；它从不执行网络 I/O。通过 cron 刷新缓存：

```bash
php tools/rules-feed.php
```

```php
$config['rule_feed'] = [
    'enabled' => true,
    'url' => 'https://rules.example/feed.json',
    'public_key' => getenv('PHP_SHIELD_RULE_FEED_PUBLIC_KEY'),
    'cache_file' => '/var/lib/php-shield/rules.json',
    'max_rules' => 200,
    'timeout' => 2,
];
```

与内置规则冲突的规则名称会被忽略。缓存缺失或无效时会记录错误，并保留内置规则生效（失败开放）。已验证的规则会按路径、mtime 和大小缓存在进程内；当 `rule_feed.enabled` 为 true 时需要 `sodium` 扩展，并会在构造时检查。

## WebAuthn / 通行密钥

`Support\WebAuthn` 是用于 ES256 和 RS256 通行密钥的服务端验证器。它构建创建/认证选项，验证注册证明对象（客户端数据、RP ID 哈希、UP/AT 标志、凭据 ID、COSE 密钥），并限制 CBOR 深度和载荷大小；同时验证断言，包括 origin、challenge、签名和签名计数器。

```php
use Deynekin\PhpShield\Support\WebAuthn;

$challenge = WebAuthn::base64UrlEncode(random_bytes(32));
$options = WebAuthn::authenticationOptions('admin.example.test', $challenge, $credentialIds);

$counter = WebAuthn::verifyAssertion(
    $response['clientDataJSON'],
    $response['authenticatorData'],
    $response['signature'],
    $storedPublicKey,
    $challenge,
    'https://admin.example.test',
    'admin.example.test',
    $storedCounter
);

if ($counter === null) {
    throw new RuntimeException('Passkey authentication failed');
}
```

注册时不会验证认证声明；只在已认证的管理员操作之后存储凭据。拒绝未知凭据 ID，并在每次成功断言后更新存储的签名计数器。

## 固定 SSRF 检查结果的出站传输

`Ip\SsrfGuard` 验证协议（`http`/`https`）、端口（80/443），拒绝凭据，解析主机名并拒绝环回、私有、链路本地、元数据、组播和保留的 IPv4/IPv6 范围。`CurlTransport` 只解析一次目标，并用 `CURLOPT_RESOLVE` 固定检查过的公网地址，禁用环境代理，要求 HTTPS，禁用重定向，验证请求头名称/值并启用 TLS 验证。

## 密码辅助工具与泄露密码检查

`Support\PasswordPolicy` 强制执行长度、字符类别、常见密码和用户名检查；`Support\PasswordHasher` 优先使用 Argon2id。`ThreatIntel\BreachedPasswordChecker` 执行 Have I Been Pwned k-匿名范围查询（只有五字符的 SHA-1 前缀会离开进程）。HIBP 检查默认禁用（`admin.reject_breached_passwords`），在提供商或缓存出错时失败开放，但在可用时仍返回提供商的答复。

## 恶意软件 / webshell 扫描器

`Scanner\MalwareScanner` 只读扫描 PHP 系列文件，查找 webshell 名称、混淆的 `eval`、超全局变量执行、上传写入以及危险的 `preg_replace /e` 模式；符号链接和超过 2 MB 的文件会被跳过。

```bash
php tools/malware-scan.php /var/www/app
php tools/malware-scan.php /var/www/app --json --ext=php,phtml --exclude=vendor
```

退出码：`0` 无发现，`1` 有发现，`2` 用法错误或路径无效。它是基于签名的层，不能替代文件完整性监控或事件响应。

## 规范化的 `whitelisted_paths`

白名单路径只在精确匹配或 `*` 通配符匹配时跳过载荷和请求头扫描，速率限制、封禁、GeoIP、爬虫验证和信誉查询仍然运行。匹配有意保持严格：编码（`%`）、点段（`..`）、重复斜杠、反斜杠、控制字符和非 origin-form URI 永远不会被加入白名单，并会继续被扫描。
