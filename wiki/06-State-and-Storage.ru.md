# Состояние и хранилище
[English](06-State-and-Storage.md) · **Русский** · [Deutsch](06-State-and-Storage.de.md) · [Español](06-State-and-Storage.es.md) · [中文](06-State-and-Storage.zh.md) · [हिन्दी](06-State-and-Storage.hi.md)

`Middleware\SecurityMiddleware` владеет состоянием и ничем больше: блокировки, журнал инцидентов, счётчики неудачных попыток, очистка и статистика. Он никогда не сканирует нагрузку — это работа слоя решения (ADR-005).

Доступ к нему через щит:

```php
$state = $shield->middleware();
```

## Блокировки

```php
$state->isIpBlocked('203.0.113.5');

$state->blockIp('203.0.113.5', 'scanner', $state::SEVERITY_HIGH);   // temporary, lifetime from severity
$state->blockPermanently('203.0.113.5', 'manual decision');          // operator only
$state->unblockIp('203.0.113.5');

$state->activeBlocks(50);      // the 50 newest active blocks, for a dashboard or a CLI report
```

Временная блокировка с неположительным сроком никогда не становится постоянной: `blockIp()` игнорирует её, когда `block_duration` равен `0`, `AdminDashboard::blockIp()` применяет значение по умолчанию 3600 с, а `MysqlBlockStore::block()` применяет то же значение по умолчанию 3600 с для временной блокировки без пригодного срока. Только явная блокировка `permanent` не получает срока истечения.

## Неудачные попытки

```php
$state->recordFailedAttempt('203.0.113.5');   // call it from your login handler
$state->failedAttempts('203.0.113.5');
$state->clearFailedAttempts('203.0.113.5');   // after a successful login
```

При `max_failed_attempts` (25) следующий запрос блокируется один раз, а счётчик очищается.

## Инциденты

```php
$state->recordIncident('203.0.113.5', 'login_bruteforce', 'Ten failed logins', 'high', ['endpoint' => '/login'], $userId);
$state->recentIncidentCount('203.0.113.5', 600);   // last 10 minutes
$state->recentIncidents(50);
```

Аргумент `context` проходит очистку (redaction) с помощью `Support\PayloadRedactor` перед сохранением (чувствительные ключи, объекты, глубина, длина строк и лимиты элементов массивов) и кодируется в JSON с заменой некорректного UTF-8, поэтому бинарная нагрузка не может превратить обработку угроз в фатальный `JsonException` (это был дефект 1.x), а учётные данные не попадают в журнал.

## Статистика и обслуживание

```php
$stats = $state->stats();   // totals by type and severity, top addresses, active block count
$state->cleanup(30);        // retention in days: expired blocks, old incidents, stale counters/admin failures
```

Запланируйте оба вида очистки: `cleanup()` для таблиц щита и `DatabaseRateLimiter::prune()` для таблицы ограничения частоты.

```sql
DELETE FROM php_shield_ip_blocks        WHERE block_type = 'temporary' AND expires_at <= NOW();
DELETE FROM php_shield_incidents        WHERE occurred_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
DELETE FROM php_shield_failed_attempts  WHERE last_attempt_at < DATE_SUB(NOW(), INTERVAL 1 DAY);
DELETE FROM php_shield_admin_login_attempts WHERE last_failure_at < DATE_SUB(NOW(), INTERVAL 1 DAY) AND (locked_until IS NULL OR locked_until < NOW());
DELETE FROM php_shield_rate_counters    WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
DELETE FROM php_shield_ip_reputation    WHERE expires_at <= NOW();
```

## Таблицы

| Таблица | Содержимое |
|---|---|
| `php_shield_ip_blocks` | временные и постоянные блокировки, с `severity`, `reason` и `expires_at` |
| `php_shield_incidents` | журнал: тип, серьёзность, описание, JSON-контекст, адрес, id пользователя |
| `php_shield_failed_attempts` | счётчики по адресу с временем последней попытки |
| `php_shield_admin_login_attempts` | серверный счётчик неудачных входов администратора, последняя неудача и `locked_until` с ключом `admin_login:<client IP>` |
| `php_shield_totp_counters` | наибольший принятый временной шаг TOTP на SHA-256 секрета администратора; делает коды одноразовыми |
| `php_shield_reputation_queue` | адреса, ожидающие поиска в AbuseIPDB (асинхронный режим), с числом попыток и `next_attempt_at` |
| `php_shield_rate_counters` | корзины скользящего окна: одна строка на ключ ограничения частоты и начало окна со счётчиком попаданий; предыдущая корзина взвешивается при чтении |
| `php_shield_ip_reputation` | кешированные ответы о репутации с их сроком действия |

Схема находится в `../migrations/schema.sql`. Таблицы создаются при первом использовании, пока `auto_migrate` равен `true`; в продакшене примените схему один раз и установите `auto_migrate` в `false` (или используйте `../config/production.php`), чтобы DDL не выполнялся на пути обработки запроса. Таблица 2.1 `php_shield_rate_limit` больше не записывается, и её можно удалить после обновления.

## Интерфейсы хранилища

| Интерфейс | Назначение |
|---|---|
| `Storage\BlockStoreInterface` | блокировки, инциденты, статистика — минимум, который должно уметь хранилище состояния |
| `Storage\FailedAttemptStoreInterface` | опционально: счётчики и эскалация |
| `Storage\MaintenanceStoreInterface` | опционально: очистка по срокам хранения и прунинг |
| `Storage\AdminLoginStoreInterface` | опционально: постоянный счётчик неудач администратора, блокировка и очистка |
| `Storage\TotpReplayStoreInterface` | опционально: атомарный счётчик максимального использованного шага TOTP на секрет |

Минимальное пользовательское хранилище реализует только первый интерфейс, и щит корректно деградирует: счётчики и очистка просто перестают быть доступны. Путь администратора переключается на сессионную блокировку/счётчик TOTP, когда опциональные постоянные интерфейсы отсутствуют; `MysqlBlockStore` реализует их все.

```php
$shield = ShieldFactory::createWithComponents($blockStore, $rateLimiter, $config);
```

Пользовательское хранилище должно соблюдать контракт часов: сравнивать и вычислять сроки истечения в SQL (`NOW()`, `DATE_ADD`, `DATE_SUB`), никогда не с помощью `date()` в PHP.
