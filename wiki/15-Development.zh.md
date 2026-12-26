# 开发
[English](15-Development.md) · [Русский](15-Development.ru.md) · [Deutsch](15-Development.de.md) · [Español](15-Development.es.md) · **中文** · [हिन्दी](15-Development.hi.md)

## 本地环境

```bash
git clone https://github.com/paulmann/PHP-Shield.git
cd PHP-Shield
composer install
composer test          # PHPUnit, no services required
composer phpstan       # level max
composer cs-check      # coding standard, dry run
composer cs-fix        # apply it
```

需要 PHP 8.5.14+。发布前请在 PHP 8.5.14 上运行测试套件。

## 四道关卡

| 关卡 | 命令 | 证明什么 |
|---|---|---|
| 单元测试 | `composer test` | 296 个测试，816 个断言，不需要数据库 |
| 静态分析 | `composer phpstan` | 最高级别，零错误，覆盖包括 `Admin` 在内的 `src` |
| 编码规范 | `composer cs-check` | 统一风格，无需争论 |
| 语法检查 | 对每个文件执行 `php -l` | 合并没有破坏任何内容 |

CI（`.github/workflows/ci.yml`）在 PHP 8.5.14 上运行前三项，另外还运行
`composer validate --strict` 和对每个 PHP 文件的语法检查。恶意软件扫描器 CLI 是
`php tools/malware-scan.php <path>`（只读）；签名规则源通过 `php tools/rules-feed.php`
刷新。新增测试覆盖 GeoIP CSV 查询（包括请求路径上的缓存复用）、签名规则源验证/缓存、
WebAuthn ES256 注册/断言限制、白名单路径规范化、出站传输加固、管理员认证顺序、
重定向清理、ReDoS 边界、严格嵌套配置类型、NUL 安全恶意软件扫描以及 IP 范围规范化。

## 集成检查

这些检查需要外部服务，应有意运行，而不是每次提交都运行：

```bash
# real MySQL: creates its own tables in the given database, never drops a database
MYSQL_PWD=... php -d extension=mysqli tools/db-selftest.php php_shield_test

# one live reputation lookup (costs quota, prints the raw answer and the parsed value)
ABUSEIPDB_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8
ABUSEIPDB_RU_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/db-selftest.php` 覆盖临时和永久封禁、严重级别时长、事件、计数器、清理、
速率限制器、信誉缓存和数据表集合——共 39 项检查。

## 添加规则、提供商或存储

- **规则：** 继承 `Detection\AbstractRule` 的类，实现使用 `$this->match(...)` 的
  `getName()`、`getCategory()`、`check()`；在 `RuleFactory::RULE_MAP` 中注册；添加正向
  **和**负向测试；更新 `README.md`（六个语言文件）和
  [检测规则](03-Detection-Rules.zh.md)中的规则表。
- **提供商：** `ThreatIntel\ReputationProviderInterface`（`name()`、`lookup()`），返回
  `IpReputation` 或 `null`，无法回答时抛出 `ThreatIntelException`；在
  `ShieldFactory::buildProviders()` 中接入；用假传输测试，永远不要走真实网络。
- **存储：** `Storage\BlockStoreInterface`；可选能力是单独的接口，这样最小存储可以保持
  精简。在 SQL 中计算过期时间，永远不要在 PHP 中使用 `date()`。

## 不可协商的代码规则

1. 永远不要信任不是你追加的转发头（ADR-003）。
2. 不自动执行永久封禁（ADR-002）。
3. 基础设施故障失败开放并记录日志（ADR-006）。
4. 数据库掌管时钟（ADR-009）。
5. 配置是有类型的；无意义的值会抛出 `ConfigurationException`（F-10）。
6. `Shield` 负责决策，`SecurityMiddleware` 负责存储（ADR-005）。

## 文档流水线

长文档位于 `wiki/*.md`，并发布到 GitHub wiki。README 有六种语言，规则表会出现在
所有语言版本中。

```bash
ghagent wiki build --root .      # wiki/*.md → .ghagent/wiki with a sidebar and a footer
ghagent wiki verify --root .     # links, H1, fences, BOM/CRLF, orphan pages
ghagent wiki publish --root . --push --message "..."
ghagent doc --root .             # markdown lint over the repository
ghagent audit --root .           # repository hygiene score
```

`README.md` 是基准；各语言翻译跟随它。快速开始或规则表的改动会触及全部六个文件。

## 发布

1. `CHANGELOG.md`：把 `Unreleased` 条目移到新版本下，并写上今天的日期。
2. 在出现版本号的地方更新版本号（徽章、`CITATION.cff`）。
3. 运行 `composer test`、`composer phpstan`、`composer cs-check` 和数据库自测。
4. 以所有者身份提交，打标签 `vX.Y.Z`，推送标签。
5. 创建 GitHub release，正文使用 `CHANGELOG.md` 中对应的小节。

## 拉取请求

- 描述动机以及任何误报方面的考虑。
- 没有负向测试的规则不会通过评审。
- 在同一个提交中更新 `CHANGELOG.md`；当公共 API 或配置发生变化时，更新 `README.md`
  和 wiki。
- 永远不要提交密钥、真实客户地址或生产主机名。
