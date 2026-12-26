# Архитектура
[English](13-Architecture.md) · **Русский** · [Deutsch](13-Architecture.de.md) · [Español](13-Architecture.es.md) · [中文](13-Architecture.zh.md) · [हिन्दी](13-Architecture.hi.md)

## Четыре слоя, два класса, у каждого своя задача

```text
src/
├── ShieldFactory.php              ← wiring from configuration
├── Middleware/
│   ├── Shield.php                 ← decision: inspect() / isRequestAllowed()
│   └── SecurityMiddleware.php     ← state: blocks, incidents, counters, cleanup
├── Detection/                     ← rules + registry
├── ThreatIntel/                   ← AbuseIPDB.com / .ru, cache, circuit breaker
├── Ip/                            ← safe client IP resolution, CIDR, SSRF, FCrDNS
├── GeoIp/                         ← GeoIP country resolver
├── Scanner/                       ← read-only malware scanner
├── RateLimiting/                  ← database + Redis limiters
├── Storage/                       ← block store interfaces + MySQL
├── Admin/                         ← dashboard logic, sessions, CSRF
├── Support/                       ← typed config, redaction, headers
└── Exception/
```

| Слой | Класс | Отвечает за | Не должен |
|---|---|---|---|
| Решение | `Middleware\Shield` | ограничения частоты, сканирование нагрузки и заголовков, репутация, вердикт | писать в хранилище напрямую |
| Состояние | `Middleware\SecurityMiddleware` | блокировки, журнал инцидентов, счётчики неудачных попыток, очистка, статистика | что-либо обнаруживать |
| Обнаружение | `Detection\*` | оценку значения, одно правило на каждую задачу | знать о хранилище |
| Знания | `ThreatIntel\*` | ответ провайдера, кеш, размыкатель цепи | блокировать запрос |

```mermaid
flowchart LR
    APP["Application code"] --> SH["Shield: the decision"]
    SH --> DET["Detection rules: 14 rules and the registry"]
    SH --> TI["ReputationChecker: providers, cache, quota, breaker"]
    SH --> RL["RateLimiter: database or Redis"]
    SH --> SM["SecurityMiddleware: the state"]
    SM --> BS["MysqlBlockStore"]
    SM --> STATS["incidents, counters, cleanup, statistics"]
    BS --> DB["php_shield_* tables"]
    RL --> DB
    TI --> DB
```

## Решения, стоящие за структурой

| ADR | Решение | Последствие |
|---|---|---|
| [001](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md) | каждая категория обнаружения — класс, реализующий `RuleInterface`, создаваемый `RuleFactory` | правила тестируются изолированно, проекты регистрируют свои без форка |
| 002 | оценки накапливаются, блокирует только сумма выше `block_threshold` | никакое регулярное выражение не может навсегда забанить клиента; постоянные блокировки — действие оператора |
| 003 | forwarded-заголовки читаются справа налево и только от `trusted_proxies` | никакого адреса, выбранного клиентом, и скрытого обхода |
| 004 | `BlockStoreInterface` и `RateLimiterInterface` — единственные контракты хранилища | MySQL — одна из реализаций; тестам не нужны сервисы |
| 005 | обнаружение и состояние — отдельные классы | единый источник истины у каждого; API состояния работает из обработчика входа или CLI |
| 006 | сбои инфраструктуры работают fail-open и логируются | сбой базы данных или API — не сбой сайта |
| 007 | один клиент для обоих сообществ AbuseIPDB | `.com`, `.ru` или оба, в настроенном порядке, проверяется контрактными тестами |
| 008 | кеш, окно квоты и размыкатель цепи стоят перед `/check` | всплеск стоит одного запроса, сломанный провайдер не стоит ничего |
| 009 | каждый срок истечения вычисляется в SQL | библиотека не зависит от часового пояса; `date()` запрещён в сравниваемых сохранённых значениях |

Полный текст с альтернативами и отклонёнными вариантами — в [docs/adr.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md).

## Поток запроса

```mermaid
flowchart TD
    REQ(["HTTP request"]) --> INSPECT["Shield::inspect()"]
    INSPECT --> ENABLED{"enabled?"}
    ENABLED -->|no| ALLOW(["allow"])
    ENABLED -->|yes| TRUSTED{"client IP in trusted_ips?"}
    TRUSTED -->|yes, never counted| ALLOW
    TRUSTED -->|no| BLOCKED{"address blocked?"}
    BLOCKED -->|yes| DENY403["403 ip_blocked"]
    BLOCKED -->|no| FAILS{"failed attempts at limit?"}
    FAILS -->|yes| BLOCK1["block once"]
    BLOCK1 --> DENY403B["403 too_many_failures"]
    FAILS -->|no| RATE{"rate limit exceeded?"}
    RATE -->|yes| BLOCK2["block 300 s"]
    BLOCK2 --> DENY429["429 rate_limited"]
    RATE -->|no| REPUTATION["IP reputation: cache, provider fallback, breaker"]
    REPUTATION --> SCORED{"abuse score"}
    SCORED -->|block_score and above| BLOCK3["block + incident"]
    BLOCK3 --> DENY403C["403 ip_reputation"]
    SCORED -->|flag_score and above| JOURNAL1["journal only"]
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent"]
    FINDING -->|clean| HEADERS
    HEADERS -->|scanner| JOURNAL3["journal or block"]
    HEADERS -->|clean| ALLOW
    JOURNAL3 --> ALLOW
    ALLOW --> DECISION["decision array: blocked, status, reason, detail, score, findings"]
    DENY403 --> DECISION
    DENY403B --> DECISION
    DENY429 --> DECISION
    DENY403C --> DECISION
    DENY403D --> DECISION
    DENY403E --> DECISION
    DECISION --> APP(["application or error response"])
    classDef allow fill:#d3f9d8,stroke:#2f9e44,color:#000000
    classDef deny fill:#ffe3e3,stroke:#c92a2a,color:#000000
    classDef step fill:#e7f5ff,stroke:#1c7ed6,color:#000000
    class ALLOW,APP allow
    class DENY403,DENY403B,DENY429,DENY403C,DENY403D,DENY403E deny
    class INSPECT,SCAN,DECISION step
```

Порядок и есть дизайн: сначала дешёвые проверки, сеть последней, а доверенный адрес выходит до выполнения любой работы.

## Точки расширения

| Что вы хотите | Реализуйте | Подключите через |
|---|---|---|
| правило обнаружения | `Detection\AbstractRule` | `RuleFactory::register()`, затем `enabled_rules` |
| провайдера репутации | `ThreatIntel\ReputationProviderInterface` | `ShieldFactory::buildProviders()` |
| бэкенд хранилища | `Storage\BlockStoreInterface` (+ необязательные интерфейсы возможностей) | `ShieldFactory::createWithComponents()` |
| лимитер частоты | `RateLimiting\RateLimiterInterface` | `ShieldFactory::createWithComponents()` |
| другую политику IP клиента | `Ip\IpResolver` | `createWithComponents(..., ipResolver: ...)` |
| провайдера GeoIP | `GeoIp\CountryResolverInterface` | `Shield` / `createWithComponents(..., countryResolver: ...)` |

## Что намеренно отсутствует

- плагины, события и контейнер: библиотека работает внутри чужого пути запроса и должна оставаться предсказуемой;
- очередь или фоновый воркер: очистка — запланированный вызов, а не демон;
- второй движок хранилища ради самого факта: MySQL и Redis покрывают формы развёртывания, на которые нацелен проект, а интерфейсы оставляют остальное приложению.
