# Разработка
[English](15-Development.md) · **Русский** · [Deutsch](15-Development.de.md) · [Español](15-Development.es.md) · [中文](15-Development.zh.md) · [हिन्दी](15-Development.hi.md)

## Локальная настройка

```bash
git clone https://github.com/paulmann/PHP-Shield.git
cd PHP-Shield
composer install
composer test          # PHPUnit, no services required
composer phpstan       # level max
composer cs-check      # coding standard, dry run
composer cs-fix        # apply it
```

Требуется PHP 8.5.14+. Перед релизом прогоняйте набор тестов на PHP 8.5.14.

## Четыре обязательных проверки

| Проверка | Команда | Что доказывает |
|---|---|---|
| Модульные тесты | `composer test` | 296 тестов, 816 утверждений, без базы данных |
| Статический анализ | `composer phpstan` | уровень max, ноль ошибок, `src`, включая `Admin` |
| Стандарт кодирования | `composer cs-check` | один стиль, без споров |
| Синтаксис | `php -l` по каждому файлу | ничего не сломано слиянием |

CI (`.github/workflows/ci.yml`) запускает первые три на PHP 8.5.14, а также `composer validate --strict` и проверку синтаксиса каждого PHP-файла. CLI сканера malware — `php tools/malware-scan.php <path>` (read-only); подписанный фид правил обновляется через `php tools/rules-feed.php`. Новые тесты покрывают поиск по CSV GeoIP (включая повторное использование кеша в пути запроса), проверку/кеширование подписанного фида правил, ограничения регистрации/утверждения WebAuthn ES256, канонизацию whitelisted-путей, усиление исходящего транспорта, порядок аутентификации в админке, очистку редиректов, границы ReDoS, строгие типы вложенной конфигурации, NUL-безопасное сканирование malware и канонизацию диапазонов IP.

## Интеграционные проверки

Они требуют сервисов и запускаются намеренно, а не на каждом коммите:

```bash
# real MySQL: creates its own tables in the given database, never drops a database
MYSQL_PWD=... php -d extension=mysqli tools/db-selftest.php php_shield_test

# one live reputation lookup (costs quota, prints the raw answer and the parsed value)
ABUSEIPDB_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8
ABUSEIPDB_RU_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/db-selftest.php` покрывает временные и постоянные блокировки, сроки по серьёзности, инциденты, счётчики, очистку, лимитер частоты, кеш репутации и набор таблиц — 39 проверок.

## Добавление правила, провайдера или хранилища

- **Правило:** класс, наследующий `Detection\AbstractRule`, с `getName()`, `getCategory()`, `check()`, использующий `$this->match(...)`; зарегистрируйте его в `RuleFactory::RULE_MAP`; положительные **и** отрицательные тесты; обновите таблицу правил в `README.md` (шесть языковых файлов) и [Правила обнаружения](03-Detection-Rules.ru.md).
- **Провайдер:** `ThreatIntel\ReputationProviderInterface` (`name()`, `lookup()`), `IpReputation` или `null`, `ThreatIntelException`, когда он не может ответить; подключите в `ShieldFactory::buildProviders()`; тестируйте с поддельным транспортом, никогда по сети.
- **Хранилище:** `Storage\BlockStoreInterface`; необязательные возможности — отдельные интерфейсы, чтобы минимальное хранилище оставалось небольшим. Вычисляйте сроки в SQL, никогда через `date()`.

## Незыблемые правила кода

1. Никогда не доверяйте forwarded-заголовку, который вы не добавили сами (ADR-003).
2. Никаких автоматических постоянных банов (ADR-002).
3. Сбои инфраструктуры работают fail-open и логируются (ADR-006).
4. База данных владеет часами (ADR-009).
5. Конфигурация типизирована; бессмыслица вызывает `ConfigurationException` (F-10).
6. `Shield` решает, `SecurityMiddleware` хранит (ADR-005).

## Конвейер документации

Полная документация живёт в `wiki/*.md` и публикуется в GitHub wiki. README существует на шести языках, и таблица правил присутствует во всех.

```bash
ghagent wiki build --root .      # wiki/*.md → .ghagent/wiki with a sidebar and a footer
ghagent wiki verify --root .     # links, H1, fences, BOM/CRLF, orphan pages
ghagent wiki publish --root . --push --message "..."
ghagent doc --root .             # markdown lint over the repository
ghagent audit --root .           # repository hygiene score
```

`README.md` каноничен; переводы следуют за ним. Изменение быстрого старта или таблицы правил затрагивает все шесть файлов.

## Релиз

1. `CHANGELOG.md`: перенесите записи `Unreleased` под новую версию с сегодняшней датой.
2. Поднимите версию там, где она встречается (бейджи, `CITATION.cff`).
3. `composer test`, `composer phpstan`, `composer cs-check`, самопроверка БД.
4. Закоммитьте как владелец, поставьте тег `vX.Y.Z`, отправьте тег.
5. Создайте GitHub release с разделом из `CHANGELOG.md` в качестве тела.

## Pull request'ы

- Опишите мотивацию и любые соображения о ложных срабатываниях.
- Правило без отрицательного теста отклоняется.
- Обновите `CHANGELOG.md` в том же коммите; обновите `README.md` и вики, когда меняется публичный API или конфигурация.
- Никогда не коммитьте секрет, реальный адрес клиента или имя производственного хоста.
