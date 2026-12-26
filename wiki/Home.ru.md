# PHP Shield
[English](Home.md) · **Русский** · [Deutsch](Home.de.md) · [Español](Home.es.md) · [中文](Home.zh.md) · [हिन्दी](Home.hi.md)

![PHP Shield](https://raw.githubusercontent.com/paulmann/PHP-Shield/main/assets/social-preview.png)

**Модульный межсетевой экран запросов для PHP**: локальное обнаружение угроз, репутация IPv4/IPv6 (AbuseIPDB.com и AbuseIPDB.ru), ограничение частоты запросов, блокировка IP со сроками, зависящими от серьёзности, журнал инцидентов и панель администратора.

Одна точка входа, `Deynekin\PhpShield\Middleware\Shield::inspect()`, отвечает на единственный вопрос: **может ли этот запрос быть обработан, и если нет, то почему?**

## Что это такое

| Слой | Класс | Ответственность |
|---|---|---|
| Решение | `Middleware\Shield` | ограничения частоты, сканирование нагрузки и заголовков, репутация IP, вердикт |
| Состояние | `Middleware\SecurityMiddleware` | блокировки, журнал инцидентов, счётчики неудачных попыток, очистка, статистика |
| Обнаружение | `Detection\*` | подключаемые правила, оценивающие нагрузку |
| Знания | `ThreatIntel\*` | репутация AbuseIPDB.com / AbuseIPDB.ru с кешем и размыкателем цепи |

Два правила политики определяют каждое решение:

- **Одна находка никогда не приводит к постоянной блокировке.** Баллы накапливаются, и блокирует только сумма выше `block_threshold`. Постоянная блокировка — решение оператора, а не регулярного выражения.
- **Ничто не переходит в закрытое состояние при сбое инфраструктуры.** Недоступность базы данных, Redis или API означает «нет данных», а не «запретить».

## Как принимается решение по запросу

`inspect()` проходит слои в фиксированном порядке: сначала дешёвые проверки, сеть — последней, а доверенный адрес выходит из схемы до любой работы. Любая ветка заканчивается одним и тем же массивом решения, поэтому вызывающий код читает одну и ту же структуру независимо от того, разрешён запрос или отклонён.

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
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI, raw body/JSON, headers"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent + scan_headers"]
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

Ветвление по режимам стоит рядом с оценкой, а не в начале схемы: `monitor` и `challenge` меняют реакцию на находку, а не порядок проверок. Сам порядок перечислен в [Начало работы](01-Getting-Started.ru.md).

## Чем это не является

Это не замена подготовленным выражениям, экранированию вывода, CSP, аутентификации или безопасности сессий. Он выигрывает время и даёт наблюдаемость; он не исправляет дефекты приложения.

## Установка

```bash
composer require paulmann/php-shield
```

```php
$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';                 // start safe
$shield = ShieldFactory::create($config, new mysqli($host, $user, $pass, $db));

$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
```

## Куда двигаться дальше

| Если вы хотите… | Читайте |
|---|---|
| Установить его и получить первое решение | [Начало работы](01-Getting-Started.ru.md) |
| Узнать, что делает каждый ключ конфигурации | [Справочник по конфигурации](02-Configuration.ru.md) |
| Понять или настроить обнаружение | [Правила обнаружения](03-Detection-Rules.ru.md) |
| Использовать блокировку стран GeoIP, ключи доступа (passkeys), подписываемый фид правил или сканер malware | [Дополнительные защиты](16-Additional-Protections.ru.md) |
| Включить репутацию AbuseIPDB | [Репутация IP](04-IP-Reputation.ru.md) |
| Понять режимы и сроки блокировки | [Режимы и сроки блокировки](05-Modes-and-Blocks.ru.md) |
| Работать с блокировками, инцидентами и счётчиками | [Состояние и хранилище](06-State-and-Storage.ru.md) |
| Выбрать ограничитель частоты запросов | [Ограничение частоты запросов](07-Rate-Limiting.ru.md) |
| Защитить панель администратора | [Панель администратора](08-Admin-Dashboard.ru.md) |
| Работать за nginx, Cloudflare или балансировщиком | [Обратные прокси и IP клиента](09-Reverse-Proxies.ru.md) |
| Развернуть в продакшене | [Чек-лист для продакшена](10-Production-Checklist.ru.md) |
| Исправить что-то, что ведёт себя странно | [Устранение неполадок](11-Troubleshooting.ru.md) |
| Перейти с SecurityMiddleware 1.x | [Обновление](12-Upgrading.ru.md) |
| Понять устройство | [Архитектура](13-Architecture.ru.md) |
| Узнать, что нашёл обзор безопасности | [Безопасность](14-Security.ru.md) |
| Запустить тесты и анализ | [Разработка](15-Development.ru.md) |

## Требования

- PHP 8.5.14+, `ext-json`, `ext-mbstring`
- Опционально: `ext-mysqli` (хранилище MySQL и панель администратора), `ext-redis` (ограничитель частоты Redis), `ext-curl` (репутация и проверка паролей на утечки)

## В других местах

- [Репозиторий](https://github.com/paulmann/PHP-Shield) — README на шести языках:
  [English](https://github.com/paulmann/PHP-Shield/blob/main/README.md),
  [Русский](https://github.com/paulmann/PHP-Shield/blob/main/README.ru.md),
  [Deutsch](https://github.com/paulmann/PHP-Shield/blob/main/README.de.md),
  [Español](https://github.com/paulmann/PHP-Shield/blob/main/README.es.md),
  [中文](https://github.com/paulmann/PHP-Shield/blob/main/README.zh.md),
  [हिन्दी](https://github.com/paulmann/PHP-Shield/blob/main/README.hi.md)
- [Записи архитектурных решений](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md)
- [Обзор безопасности](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)
- [Сообщение об уязвимости](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)

## Лицензия

MIT.
