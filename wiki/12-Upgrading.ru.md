# Обновление
[English](12-Upgrading.md) · **Русский** · [Deutsch](12-Upgrading.de.md) · [Español](12-Upgrading.es.md) · [中文](12-Upgrading.zh.md) · [हिन्दी](12-Upgrading.hi.md)

## Обновление с 2.2.1 до 3.0.0

3.0.0 — ломающий релиз среды выполнения: **требуется PHP 8.5.14+** (`composer.json` требует `php >= 8.5.14`, CI работает на PHP 8.5.14). Установки на PHP 8.1–8.5.13 необходимо сначала обновить.

1. Обязательных изменений схемы сверх 2.2.1 не введено; примените `../migrations/schema.sql`, если ещё не сделали этого.
2. Просмотрите новые необязательные блоки конфигурации: `blocked_ranges`, `whitelisted_paths`, `crawler_verification`, `geoip`, `rule_feed` и `admin.reject_breached_passwords`. По умолчанию они отключены/пусты.
3. `whitelisted_paths` теперь сопоставляется только с каноническими путями в origin-form; закодированные URI, URI с dot-сегментами, повторными слешами или некорректные URI продолжают проходить сканирование нагрузки/заголовков. Перепроверьте существующие записи.
4. `CurlTransport` теперь разрешает и фиксирует публичные адреса назначения, отключает прокси из окружения, требует HTTPS и проверяет заголовки. Пользовательские исходящие транспорты, не являющиеся `CurlTransport`, должны применять эквивалентные правила SSRF.
5. Для использования подписанного фида правил задайте `rule_feed.public_key`/`url`/`cache_file` и запускайте `php tools/rules-feed.php` из cron; путь запроса только проверяет файл кеша.
6. Для блокировки стран GeoIP подготовьте CSV со строками `CIDR,ISO3166` и включите `geoip`; неизвестные страны работают fail-open.
7. `Support\WebAuthn` и `tools/malware-scan.php` — дополняющие компоненты, не меняющие поведение существующего входа в админку.

## Обновление с 2.2.0 до 2.2.1

2.2.1 — обратно совместимый релиз безопасности; включены все исправления аудита V-01…V-14.

1. Примените `../migrations/schema.sql`, если `auto_migrate = false`: он добавляет `php_shield_admin_login_attempts` (серверная блокировка входа в админку) и `php_shield_totp_counters` (одноразовые шаги TOTP). `php_shield_rate_counters` не требует изменения DDL; лимитер теперь пишет одну строку на ключ/корзину окна, а старые строки игнорируются и очищаются обычным образом. Воркеру теперь нужны явные непустые `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`.
2. Существующие блокировки, записанные в форме IPv4-mapped IPv6 (`::ffff:1.2.3.4`), больше не совпадают с новым каноническим ключом `1.2.3.4`. Проверьте активные строки запросом SELECT из `../migrations/schema.sql` и объедините/добавьте их заново под точечным IPv4-ключом; исторические инциденты могут оставаться как записаны.
3. Проверьте `trusted_ips`: некорректные записи, одиночные `0.0.0.0`/`::` и диапазоны `/0` теперь вызывают `ConfigurationException`. В `trusted_proxies` это уже действовало в 2.2.
4. Вызывающие `inspect()` теперь по умолчанию получают `findings => ['security_policy_violation']` вместо имён правил. Установите `'expose_findings' => true`, только если вызывающий код зависит от старых имён; в журнале инцидентов всегда есть детальные имена.
5. Если `PHP_SHIELD_CONFIG` указывает за пределы проекта, задайте `PHP_SHIELD_CONFIG_DIR` на разрешённый каталог или переместите файл внутрь проекта. Некорректные переопределения отклоняются (админка 500, воркер 2).
6. `admin.totp_secret` проверяется при создании (корректный base32, ≥16 декодированных байт). Неудачные входы в админку теперь также сохраняются на сервере (переживая потерю сессии), коды TOTP одноразовые, а недоступность лимитера/блокировки входа запрещает вход с 503. Настройте мониторинг этого намеренно fail-closed пути для админки; запросы посетителей остаются fail-open.
7. Ограничение частоты теперь представляет собой взвешенное скользящее окно из двух корзин (строки корзин MySQL; атомарный Lua-хеш Redis). Строковые ключи Redis старых версий удаляются при первом использовании. Изменение конфигурации не требуется.

## Обновление с 2.1 до 2.2

2.2 обратно совместим; разрывов API не требуется.

1. Примените `../migrations/schema.sql`: лимитер на БД теперь использует `php_shield_rate_counters` (атомарный счётчик с фиксированным окном). Таблица `php_shield_rate_limit` из 2.1 больше не записывается, и её можно удалить после проверки, что новая таблица на месте. Если `auto_migrate` равен `true`, новая таблица создаётся автоматически.
2. `public/admin/index.php` теперь требует `DB_HOST`, `DB_USER`, `DB_PASS` и `DB_NAME` в окружении — откат на `root`/пустой пароль удалён.
3. Необязательно: задайте `admin.allowed_ips`, `admin.totp_secret` и просмотрите `admin.login_limit` / `admin.login_window`; см. `../config/production.php` для пресета.
4. Обнаружение теперь сканирует имена параметров, сырые тела/JSON (`scan_raw_body`), дополнительные заголовки (`scan_headers`) и декодирует нагрузки до трёх раз; если в вашем трафике необычный JSON или заголовки, поработайте день в `monitor` и при необходимости настройте `scan_headers`.
5. `trusted_proxies` теперь отклоняет некорректные CIDR и диапазоны «всё» (`0.0.0.0/0`, `::/0`) с `ConfigurationException`; исправьте такие записи до развёртывания.

## Обновление с SecurityMiddleware 1.x

2.0 — намеренный разрыв. Имя пакета изменилось, движок решений переехал в собственный класс, а класс состояния лишился способности обнаруживать. Всё ниже механическое, кроме последнего пункта.

## Что изменилось

| 1.x | 2.0 |
|---|---|
| пакет `deynekin/security-middleware` | пакет `paulmann/php-shield`, пространство имён `Deynekin\PhpShield\` |
| `SecurityMiddleware::isRequestAllowed()` решал | `Middleware\Shield::inspect()` решает; `isRequestAllowed()` остаётся булевым фасадом |
| один класс и обнаруживал, и хранил | `Shield` обнаруживает, `SecurityMiddleware` хранит (ADR-005) |
| `ShieldFactory::create()` возвращал middleware | возвращает `Shield`; `createWithComponents()` не требует MySQL |
| фиксированная длительность блокировки для высокой оценки | сроки по серьёзности |
| `BlockStoreInterface::block($ip, $reason)` | `block($ip, $reason, $severity)`; `countIncidents()` и `getRecentIncidents()` обязательны |
| по умолчанию `mode` был `block`, `trusted_ips` охватывал приватные диапазоны | по умолчанию `monitor`, только loopback |
| — | репутация AbuseIPDB.com / AbuseIPDB.ru |

## Переход на новую точку входа

```php
// 1.x
$middleware = new SecurityMiddleware($config, $mysqli);
if (!$middleware->isRequestAllowed($_POST, $_SERVER)) {
    http_response_code(403);
    exit;
}
```

```php
// 2.0
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_POST + $_GET, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}
```

Если нужен только булев результат, `$shield->isRequestAllowed($request, $server)` всё ещё есть — но вы теряете причину, которая нужна, когда пользователь жалуется.

## Переход по вызовам состояния

```php
// 1.x
$middleware->blockIp($ip, 'scanner');
// 2.0
$shield->middleware()->blockIp($ip, 'scanner', SecurityMiddleware::SEVERITY_HIGH);
```

`recordIncident()`, `recordFailedAttempt()`, `activeBlocks()`, `stats()` и `cleanup()` переехали в объект состояния без изменений. Константы серьёзности находятся в `Middleware\SecurityMiddleware` (`SEVERITY_LOW`, `SEVERITY_MEDIUM`, `SEVERITY_HIGH`, `SEVERITY_CRITICAL`).

## Переход на пользовательское хранилище

Реализуйте новую сигнатуру и два обязательных метода инцидентов:

```php
public function block(string $ip, string $reason, string $severity = 'medium'): void;
public function countIncidents(string $ip, int $seconds): int;
public function getRecentIncidents(int $limit): array;
```

Необязательные возможности остаются необязательными: `FailedAttemptStoreInterface` и `MaintenanceStoreInterface`. Хранилище, реализующее только `BlockStoreInterface`, продолжает работать — счётчики и очистка просто недоступны.

## Миграция схемы

`auto_migrate` добавляет колонку `severity` и две новые таблицы. В продакшене примените `../migrations/schema.sql` и оставьте `auto_migrate = false`. Расхождение между DDL времени выполнения и файлом схемы (F-15) исправлено, поэтому оба пути дают одинаковый набор таблиц.

## Единственное намеренное изменение

Режим по умолчанию теперь `monitor`, а `trusted_ips` больше не освобождает приватные диапазоны. Развёртывание, полагавшееся на старые значения по умолчанию, будет выглядеть так, будто «перестало блокировать»:

1. поработайте в `monitor` несколько дней и прочитайте журнал;
2. задайте `trusted_ips` для сетей, которым вы действительно доверяете, — ничего шире;
3. переключитесь на `block`.

Это и есть предусмотренная последовательность: значения по умолчанию 1.x либо блокировали реальных пользователей, либо освобождали целые сети, и оба варианта — дефекты, а не возможности.
