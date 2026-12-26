# 反向代理与客户端 IP
[English](09-Reverse-Proxies.md) · [Русский](09-Reverse-Proxies.ru.md) · [Deutsch](09-Reverse-Proxies.de.md) · [Español](09-Reverse-Proxies.es.md) · **中文** · [हिन्दी](09-Reverse-Proxies.hi.md)

每一次决策——封禁、计数器、速率限制、信誉——都以客户端地址为键。把地址弄错不只是
产生错误的统计数据：它会产生一条绕过路径。

## 规则

只有 `REMOTE_ADDR` 位于 `trusted_proxies` 中时才会采信 `X-Forwarded-For`，并且转发链
**从右向左**读取，跳过受信任的跳点。只有当某一项右侧的每一跳都是受信任代理时，该项
才会被接受；格式错误或为空的跳点会终止遍历并回退到 `REMOTE_ADDR`：

```text
X-Forwarded-For: 1.2.3.4, 203.0.113.9      (1.2.3.4 was supplied by the client, 203.0.113.9 appended by nginx)
REMOTE_ADDR:     10.0.0.5                  (trusted proxy)
→ client = 203.0.113.9
```

改为读取最左侧的条目——直觉上的读法——会把客户端身份的控制权交给客户端。如果这个伪造
地址恰好匹配某个 `trusted_ips` 条目，整个防护都会被绕过。这是 1.x 中真实存在的缺陷，
已在 2.0.0 中修复，并由 `IpResolverTest` 固定下来。

`X-Real-IP` 只会在请求来自受信任代理**并且 `X-Forwarded-For` 不存在时**使用。优先使用
完整的 `X-Forwarded-For` 链；把边缘代理配置为覆盖（而不是追加或透传）`X-Real-IP`。
`X-Forwarded-For` 的标准追加模型由从右向左的遍历处理。

## 配置

```php
$config['trusted_proxies'] = [
    '10.0.0.5',          // nginx on the same host
    '172.16.0.0/12',     // the load balancer network
];
```

列表要保持精确。覆盖范围超过代理的 `/8` 只是换个形状的同一个 bug。
无效范围和全匹配范围（`0.0.0.0/0`、`::/0`）会被 `ConfigurationException` 拒绝，而不是
悄悄把每个对端都接受为受信任代理。

## 常用配置

**同一主机上的 nginx：**

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```php
$config['trusted_proxies'] = ['127.0.0.1', '::1'];
```

**Cloudflare：**客户端地址在 `CF-Connecting-IP` 中，本库不会读取它（这是另一个客户端
可能尝试设置的请求头）。可以把源站访问限制为 Cloudflare 范围，让 `X-Forwarded-For`
传递地址，或者自行读取 `CF-Connecting-IP` 并把自定义的 `$server['REMOTE_ADDR']` 传给
`inspect()`。Cloudflare 在 <https://www.cloudflare.com/ips/> 公布当前范围——请从那里
复制列表，而不是硬编码旧快照。

**AWS ALB / NLB：**把负载均衡器子网的 CIDR 放入 `trusted_proxies`；当前 AWS 范围以 JSON
形式公布在 <https://ip-ranges.amazonaws.com/ip-ranges.json>（按 `region` 和
`service: "ELB"` / `"AMAZON"` 过滤）。AWS 宣布范围变更后要验证列表。

**连续两个代理**（CDN → nginx → PHP）：链是 `client, cdn-edge`；从右向左读取并跳过
受信任跳点，会落在 CDN 边缘地址上，除非边缘也在 `trusted_proxies` 中。两个跳点都要
列出来。

## IPv6

`IpResolver` 通过 `inet_ntop(inet_pton())` 规范化 IPv6，包括区域标识符
（`fe80::1%eth0`）和压缩形式，因此 `2001:db8::1` 和 `2001:0db8:0000::1` 是同一个地址。
IPv4 映射的 IPv6（`::ffff:1.2.3.4`）会以纯 IPv4 `1.2.3.4` 存储，因此两种写法共享
同一个封禁/事件键。`Ip\CidrMatcher` 中的 CIDR 匹配对两个地址族使用同一种二进制比较。

## 验证你的配置

记录防护实际做出的决策，而不是你的假设：

```php
error_log(json_encode([
    'remote' => $_SERVER['REMOTE_ADDR'] ?? null,
    'forwarded' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
    'client' => $decision['detail'],
]));
```

然后发送一个带有伪造最左侧条目的请求：

```bash
curl -H 'X-Forwarded-For: 127.0.0.1' https://example.test/
```

如果结果显示客户端是 `127.0.0.1`，请停下来，在启用 `block` 模式之前修正
`trusted_proxies`：其他所有保护都位于它之后。

现在每个威胁/速率限制事件的上下文还会携带 `client_ip`（解析后的地址）和 `remote_addr`
（原始 `REMOTE_ADDR`），因此即使没有报错，事件日志中也能看到不一致。更改代理拓扑时
请同时检查两者。
