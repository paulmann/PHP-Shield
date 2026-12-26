# 检测规则
[English](03-Detection-Rules.md) · [Русский](03-Detection-Rules.ru.md) · [Deutsch](03-Detection-Rules.de.md) · [Español](03-Detection-Rules.es.md) · **中文** · [हिन्दी](03-Detection-Rules.hi.md)

## 随附的十四条规则

| 规则 | 类别 | 分值 | 捕获内容 |
|---|---|---|---|
| `sql_injection` | injection | 50 `UNION SELECT`，80 `DROP TABLE`，60 `SLEEP(`，70 `WAITFOR`，30 恒真条件，25 混淆 | 堆叠查询、时间盲注探测、`' OR 1=1`、`/**/` 和 `/*!50000*/` 注释、`CHAR()`/`CONCAT()`/`0x`、`INFORMATION_SCHEMA`、`INTO OUTFILE` |
| `xss` | xss | 90 `<script`，80 危险属性 URI，75 `data:text/html`，60 事件处理器，65 `eval(` | 脚本注入、`on*=` 处理器、`javascript:`/`data:` URI、`srcdoc`、`document.cookie` |
| `command_injection` | injection | 85 `system(`/shell 管道到 shell，75 分隔符/`powershell -c`，70 `$()`/路径，60 反引号命令 | shell 元字符、换行、`$()`、`${IFS}`、管道、Windows shell |
| `path_traversal` | path | 95 `/etc/shadow`，90 `/etc/passwd`，70 `../etc`/编码，60 重复 `../` | 目录穿越、敏感文件探测、`....//`、编码穿越、`.htaccess` |
| `file_inclusion` | inclusion | 90 `expect://`，85 `php://filter`/`phar://`，80 远程包含，75 `php://input`/`zip://`，70 其他包装器 | 包装器滥用、RFI、`data://`、`glob://`、`file://` |
| `suspicious_header` | headers | 70 sqlmap/nikto/nmap/nuclei/ffuf，60 masscan/zgrab/gobuster/wpscan | 扫描器 User-Agent |
| `xxe` | injection | 75 `<!ENTITY`/`SYSTEM "file://…"`，65 `<!DOCTYPE … [` | XML 外部实体载荷 |
| `ssti` | injection | 75 `__class__`/`__mro__` 链，65 模板上下文对象，60 `{% include %}` | 服务端模板注入 |
| `nosql_injection` | injection | 55 JSON 操作符载荷，45 `$ne`/`$where`/`$regex` | NoSQL/MongoDB 操作符注入 |
| `deserialization` | injection | 80 PHP 序列化对象，75 Java 流/gadget 类 | 不安全的反序列化 |
| `webshell` | webshell | 85 webshell 名称/`eval(base64_decode())`，70 超全局变量执行 | webshell/后门载荷 |
| `header_injection` | headers | 70 `%0d%0a` + 请求头名称，55 CRLF 对 | HTTP 请求头拆分 |
| `ssrf` | ssrf | 75 云元数据，65 内网 URL/协议 | SSRF 与元数据探测 |
| `probe_path` | probe | 60 `/.env`/`/.git/`/转储文件，50 管理控制台，25 WordPress 探测 | 扫描器路径探测 |

值会以原始形式以及最多三轮解码后的形式进行测试（URL 解码、`stripslashes`、
HTML 实体和去除 NUL），因此 `%253Cscript%253E` 和 `&lt;script&gt;` 同样会被捕获。参数
名称、原始 `REQUEST_URI`、原始请求体/JSON（最多 `max_body_scan_bytes`）以及 `scan_headers`
中列出的请求头也会被扫描，所以放在 `Referer`、`Cookie` 或 JSON API 请求体中的载荷
也能被发现。每条规则对每个字段只记录一次命中，因此二次编码的载荷无法虚增自己的分值。

## 评分模型

- 每条规则对每个值返回第一个匹配的模式，以及它的分值和描述；
- 不同规则、不同字段的分值会累加；
- 每条规则对每个字段只记录一次命中，因此把载荷编码两次不会让分值翻倍；
- 在 `block` 模式下，总分与 `block_threshold`（默认 50）比较；在 `challenge` 模式下，
  与 `challenge_threshold`（30）比较；
- 达到或超过 `suspicious_threshold`（20）的内容每 10 分钟记录一次，且不会因此单独
  被封禁；重复的 monitor/flag 命中受 `incident_throttle_seconds` 限制。

载荷规则的分值会累加，高置信度规则可以单独越过 `block_threshold`；单条命中永远不会
导致永久封禁。永久封禁仍然由运维人员决定。国家封禁、签名规则源和扫描器见
[其他保护层](16-Additional-Protections.zh.md)。

## 通过阅读事件日志来调整

```sql
SELECT incident_type, severity, COUNT(*) AS hits
FROM php_shield_incidents
WHERE occurred_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
GROUP BY incident_type, severity
ORDER BY hits DESC;
```

然后：

1. 找出产生噪音的端点（`context` 中包含端点和字段）；
2. 降低该规则的分值，或者禁用该规则：`rules.<name>.enabled = false`；
3. 永远不要盲目提高 `block_threshold`——它会连同噪音一起掩盖真正的攻击。

## 值得注意的误报

| 情况 | 会发生什么 | 处理方式 |
|---|---|---|
| 安全网站接受包含 `' UNION SELECT` 的滥用举报 | `sql_injection` 给出高分，`block` 模式下请求被封禁 | 让该端点在 `monitor` 模式下运行，或对它禁用该规则 |
| CMS 编辑器提交包含 `onclick=` 的 HTML | `xss` 在合法内容上触发 | 对已认证的编辑器端点禁用 `xss`，其余位置保持启用 |
| 文件管理器在合法路径中传递 `../` | `path_traversal` 触发 | 在进入防护之前规范化路径，或使用规范化的 `whitelisted_paths` 条目 |
| 监控机器人使用类似扫描器的 User-Agent | `suspicious_header` 触发 | 把该地址加入 `trusted_ips`，而不是削弱规则 |

按端点调整的做法是：用不同的端点名称调用 `inspect()`，并使用为该端点禁用相应规则的
配置；或者用自己的方式评分，再与 `block_threshold` 比较。

## 编写自定义规则

```php
use Deynekin\PhpShield\Detection\AbstractRule;

final class MyRule extends AbstractRule
{
    public function getName(): string { return 'my_rule'; }
    public function getCategory(): string { return 'custom'; }

    public function check(string $value, string $fieldName): array
    {
        return $this->match('/evil/i', $value, $fieldName, 45, 'Custom evil pattern');
    }
}
```

注册它，然后启用它：

```php
use Deynekin\PhpShield\Detection\RuleFactory;

RuleFactory::register('my_rule', MyRule::class);

$config['enabled_rules'][] = 'my_rule';
```

添加规则的拉取请求需要满足：

1. 在 `src/Detection/` 中新增一个继承 `AbstractRule` 的类；
2. 实现 `getName()`、`getCategory()`、`check()`，并使用 `$this->match(...)`；
3. 在 `RuleFactory::RULE_MAP` 中注册，并且**仅当**该规则默认安全时才把名称加入
   `enabled_rules`；
4. **正向和负向**测试——没有负向用例的规则不会通过评审；
5. 更新 `README.md`（全部六种语言）和本页中的规则表。

模式要保持保守。安全库中的误报对客户来说就是服务中断；漏报则是下一层存在的理由。
