# 故障排查
[English](11-Troubleshooting.md) · [Русский](11-Troubleshooting.ru.md) · [Deutsch](11-Troubleshooting.de.md) · [Español](11-Troubleshooting.es.md) · **中文** · [हिन्दी](11-Troubleshooting.hi.md)

从决策数组开始。它会指出拒绝请求的层，因此下面大多数情况都可以从 `reason` 和
`findings` 中直接读出。

| 症状 | 原因 | 处理方式 |
|---|---|---|
| 一切都放行 | `mode = monitor` | 调整后切换到 `block` |
| `ConfigurationException: Unknown mode` | 拼写错误，例如 `blocks` | 使用 `monitor`、`challenge` 或 `block` |
| 关于规则名称的 `ConfigurationException` | `enabled_rules` 列出了未注册的规则 | 删除该名称，或先注册规则 |
| 封禁立即消失 | PHP 与 MySQL 时钟不一致 | 已处理：过期时间使用数据库时钟；检查 `auto_migrate` 以及模式是否匹配 |
| 代理后方的合法客户端收到 `403` | `trusted_proxies` 为空，因此代理地址被当作客户端 | 加入代理网络，见[反向代理](09-Reverse-Proxies.zh.md) |
| 客户端绕过所有检查 | 伪造的 `X-Forwarded-For` 匹配了 `trusted_ips` 条目 | 保持 `trusted_ips` 范围狭窄；用 `curl -H 'X-Forwarded-For: 127.0.0.1'` 验证 |
| 信誉从不封禁 | 已禁用、没有密钥、分数低于 `block_score`，或处于 `monitor` 模式 | 阅读[IP 信誉](04-IP-Reputation.zh.md)——那里的检查清单是有顺序的 |
| 故障后信誉停止工作 | 熔断器处于打开状态 | 等待 `circuit_breaker.cooldown` 秒 |
| 速率限制从不触发 | `rate_limiter = database` 且数据表缺失 | 执行 `../migrations/schema.sql` 或启用 `auto_migrate` |
| 合法突发流量收到 `429` | 共享/NAT 地址，或每分钟限制低于页面自身的子请求数 | 提高 `minute.limit`，或排除静态路由 |
| 旧表缺少 `severity` | 从 1.x 升级 | `auto_migrate` 会添加该列，或执行 `schema.sql` 中的 `ALTER` |
| 致命错误 `fetch_assoc() on bool` | 已在 2.0.0 修复（F-05） | 升级 |
| 处理威胁时出现 `JsonException` | 已在 2.0.0 修复（F-04）：无效 UTF-8 会被替换 | 升级 |
| 管理后台登录没有反应 | `admin.password_hash` 为空——按设计这会禁用登录 | 生成哈希并设置它 |
| 管理后台显示错误配置 | 部署了不同的配置文件 | `inspect()` 和管理后台必须使用同一个数组 |

## “它拦截了一个合法请求”

1. 找到该事件：规则、分值、字段、端点、地址。
2. 在 `monitor` 模式下用相同的载荷复现。
3. 决定：降低规则分值、为该端点禁用规则，或者把地址加入白名单。
4. 不要为了提高某个端点的表现而提高 `block_threshold`——它会掩盖所有地方的真实攻击。
5. 检查解封路径：地址会在其严重级别对应的时长内保持封禁，因此请用 `unblockIp()` 或
   管理后台显式解封。

## “`block` 模式下什么也没有被封禁”

| 检查项 | 方法 |
|---|---|
| 防护是否真的被调用了？ | 对一个应该触发规则的请求记录 `$decision['reason']` |
| 地址是否受信任？ | 它会在任何扫描之前返回 `allowed`；检查 `trusted_ips` 和解析后的客户端 IP |
| 分数是否超过阈值？ | 单条规则命中通常是 30–50；按设计单条命中不应封禁 |
| 规则是否启用？ | 检查 `enabled_rules` 和 `rules.<name>.enabled` |
| 载荷是否被扫描？ | 检查 `enable_content_scanning`、`scan_request_uri`，以及传入的字段名称 |

## “它很慢”

信誉是唯一会访问网络的层：默认 2 秒超时、共享缓存、熔断器以及配额窗口。如果请求路径
很慢，请按这个顺序检查：

1. `cache_ttl`——较短的 TTL 意味着每次请求都要查询一次；
2. 日志中的提供商延迟和超时；
3. 并发下的数据库限制器——迁移到 Redis；
4. 生产环境中 `auto_migrate` 意外为 `true`（每次请求都执行 DDL，F-06）。

## 没有管理后台时进行诊断

```php
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
error_log(json_encode($decision));

$stats = $shield->middleware()->stats();
$recent = $shield->middleware()->recentIncidents(20);
```

## 仍然无法解决

请提交 issue，并附上决策数组、最小配置以及 PHP/扩展版本——见
[SUPPORT.md](https://github.com/paulmann/PHP-Shield/blob/main/SUPPORT.md)。如果是漏洞，请使用
[SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md) 中的私密渠道，永远不要
公开提交 issue。
