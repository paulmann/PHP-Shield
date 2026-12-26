# Начало работы
[English](01-Getting-Started.md) · **Русский** · [Deutsch](01-Getting-Started.de.md) · [Español](01-Getting-Started.es.md) · [中文](01-Getting-Started.zh.md) · [हिन्दी](01-Getting-Started.hi.md)

## Требования

| Требование | Зачем |
|---|---|
| PHP 8.5.14+ | требует PHP 8.5.14, CI запускает PHP 8.5.14 |
| `ext-json` | сканирование нагрузки, контекст инцидентов, ответы панели администратора |
| `ext-mbstring` | многобайтовая безопасная проверка нагрузки |
| `ext-mysqli` (опционально) | хранилище блокировок MySQL, ограничитель частоты на базе данных, панель администратора |
| `ext-redis` (опционально) | ограничитель частоты Redis для конкурентного трафика |
| `ext-curl` (опционально) | репутация AbuseIPDB.com / AbuseIPDB.ru и проверка утёкших паролей через Have I Been Pwned |

## Установка

```bash
composer require paulmann/php-shield
```

Нет MySQL? Соберите щит из компонентов и передайте собственные `BlockStoreInterface` и `RateLimiterInterface` — обнаружение, заголовки и статистика продолжат работать без базы данных:

```php
$shield = ShieldFactory::createWithComponents($blockStore, $myRateLimiter, $config);
```

## Первый запрос

```php
<?php
require 'vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;

$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';              // journal everything, block nothing

$mysqli = new mysqli('127.0.0.1', 'user', 'pass', 'dbname');
$shield = ShieldFactory::create($config, $mysqli);

$decision = $shield->inspect(array_merge($_GET, $_POST), $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}

// Application logic continues...
```

Поработайте так несколько дней. Ничего не блокируется, всё подозрительное попадает в `php_shield_incidents` с именем правила, баллом и полем. Эта таблица — исходные данные для настройки.

## Массив решения

| Ключ | Тип | Значение |
|---|---|---|
| `blocked` | bool | может ли запрос быть обработан |
| `status` | int | HTTP-статус для отправки (403, 429 или 200) |
| `reason` | string | машиночитаемый код, см. ниже |
| `detail` | string | понятное человеку объяснение, безопасное для журнала |
| `score` | int | накопленный балл находок |
| `findings` | string[] | имена правил или `ip_reputation:<provider>` |

Причины: `ip_blocked`, `too_many_failures`, `rate_limited`, `ip_reputation`, `threat_detected`, `challenge_required`, `suspicious_user_agent`, `spoofed_crawler`, `country_blocked`.

`isRequestAllowed()` возвращает то же решение, сведённое к логическому значению.

## Порядок проверок

Порядок фиксирован и намеренен — дешёвая проверка никогда не выполняется после дорогой:

1. главный переключатель `enabled` → разрешить;
2. доверенный адрес → разрешить, никогда не блокируется, никогда не учитывается;
3. активная блокировка → отказ 403 `ip_blocked`;
4. политика стран GeoIP (если включена) → отказ 403 `country_blocked` или challenge;
5. проверка краулеров (если включена) → отказ 403 `spoofed_crawler` или challenge;
6. счётчик неудачных попыток выше `max_failed_attempts` → блокировка один раз, отказ 403;
7. ограничения частоты → отказ 429 `rate_limited` (записывается в журнал в режиме `monitor`);
8. репутация IP → блокировка, запись в журнал или игнорирование;
9. `whitelisted_paths` (строгие канонические пути) → пропустить шаги 10–11;
10. сканирование нагрузки (GET, POST, `REQUEST_URI`) → балл, запись в журнал, блокировка, разрешение;
11. сканирование заголовков (User-Agent) → запись в журнал или блокировка;
12. разрешить.

## Куда попадает состояние

С MySQL таблицы создаются при первом использовании (`auto_migrate`). В продакшене примените `../migrations/schema.sql` один раз и установите `auto_migrate` в `false`, чтобы DDL не выполнялся на пути запроса. Список таблиц и SQL обслуживания: [Состояние и хранилище](06-State-and-Storage.ru.md).

## Дальнейшие шаги

1. Прочитайте [Справочник по конфигурации](02-Configuration.ru.md) и задайте `trusted_ips` и `trusted_proxies`.
2. Настройте с помощью [Правила обнаружения](03-Detection-Rules.ru.md).
3. Добавьте репутацию: [Репутация IP](04-IP-Reputation.ru.md).
4. Осознанно переключите режим: [Режимы и сроки блокировки](05-Modes-and-Blocks.ru.md).
5. Перед продакшеном: [Чек-лист для продакшена](10-Production-Checklist.ru.md).
