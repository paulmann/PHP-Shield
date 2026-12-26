# Справочник по конфигурации
[English](02-Configuration.md) · **Русский** · [Deutsch](02-Configuration.de.md) · [Español](02-Configuration.es.md) · [中文](02-Configuration.zh.md) · [हिन्दी](02-Configuration.hi.md)

`../config/default.php` — аннотированный справочник; каждое значение по умолчанию ниже взято из него. Читайте конфигурацию через `Support\Config` — неверный тип, неизвестный режим или неизвестное имя правила вызывают `Deynekin\PhpShield\Exception\ConfigurationException` вместо молчаливого отключения защиты.

## Переключатели и режимы

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `enabled` | `true` | главный переключатель всего щита |
| `mode` | `monitor` | `monitor`, `challenge`, `block`; любое другое значение вызывает исключение |
| `enable_content_scanning` | `true` | сканировать нагрузку GET/POST |
| `enable_header_scanning` | `true` | сканировать заголовки запроса (User-Agent и `scan_headers`) |
| `scan_request_uri` | `true` | также сканировать `REQUEST_URI`: параметры, которые никогда не доходят до приложения, всё равно попадают на сервер |
| `scan_raw_body` | `true` | сканировать сырое тело; JSON разбирается рекурсивно, вызывающий код может передать его пятым аргументом `inspect()` |
| `max_body_scan_bytes` | `65536` | жёсткий предел для сканирования тела; заявленный `Content-Length` выше него полностью пропускает чтение `php://input` |
| `scan_headers` | `HTTP_REFERER`, `HTTP_ORIGIN`, `HTTP_COOKIE`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_REAL_IP` | дополнительные заголовки запроса, проверяемые каждым включённым правилом |
| `incident_throttle_seconds` | `600` | повторяющиеся находки monitor/flag с одного адреса записываются в журнал не чаще одного раза за окно |

## Пороги и длительности

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `block_threshold` | `50` | балл, который блокирует в режиме `block` |
| `challenge_threshold` | `30` | балл, при котором запрос отклоняется в режиме `challenge` |
| `suspicious_threshold` | `20` | записывается в журнал раз в 10 минут, никогда не блокирует |
| `expose_findings` | `false` | возвращать имена совпавших правил в `findings` решения; по умолчанию вызывающий код получает общее `security_policy_violation`, а подробности остаются в журнале инцидентов |
| `block_duration` | `3600` | базовый срок в секундах, умножается на серьёзность |
| `rate_limit_block_duration` | `300` | блокировка, применяемая при превышении ограничения частоты |
| `max_failed_attempts` | `25` | неудачные входы до однократной блокировки адреса; `0` отключает |

`severity_block_multipliers` сопоставляет серьёзности множитель срока: `low` 0.5, `medium` 1.0, `high` 4.0, `critical` 12.0. При значении `block_duration` по умолчанию это 30 минут, 1 час, 4 часа и 12 часов. Постоянная блокировка никогда не происходит автоматически.

## Адреса

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `trusted_ips` | `127.0.0.1`, `::1` | каждый адрес отсюда обходит **все** проверки и никогда не учитывается; недопустимые записи, голые `0.0.0.0`/`::` и catch-all диапазоны `/0` вызывают `ConfigurationException` при создании |
| `trusted_proxies` | пусто | только они могут задавать `X-Forwarded-For` / `X-Real-IP`; цепочка читается справа налево; недопустимые диапазоны и catch-all диапазоны (`0.0.0.0/0`, `::/0`) вызывают `ConfigurationException` |
| `blocked_ranges` | пусто | точные IP, CIDR, wildcard/group-диапазоны IPv4 (`192.0.2.*`, `192.0.2.[1-100]`) и линейные диапазоны (`192.0.2.1-192.0.2.100`), проверяются до хранилища блокировок |
| `whitelisted_paths` | пусто | шаблоны канонических путей URL (`/health`, `/api/public/*`), пропускающие сканирование нагрузки и заголовков; ограничения частоты, блокировки, GeoIP, проверка краулеров и репутация по-прежнему применяются; закодированные пути, пути с обходом и повторяющимися косыми чертами никогда не попадают в список разрешённых |
| `crawler_verification.enabled` | `false` | проверять заявленных краулеров через FCrDNS (добавляет DNS-запросы на путь обработки запроса; результаты кешируются в кеше репутации) |
| `crawler_verification.cache_ttl` | `3600` | секунды, в течение которых кешируется результат проверки краулера |
| `geoip.enabled` | `false` | включить блокировку стран по локальному CSV GeoIP (см. [Дополнительные защиты](16-Additional-Protections.ru.md)) |
| `geoip.database_path` | пусто | CSV со строками `CIDR,ISO3166` (CIDR IPv4 и IPv6) |
| `geoip.blocked_countries` | `[]` | коды ISO alpha-2, отклоняемые с `403 country_blocked` (записывается в журнал в режиме `monitor`) |
| `geoip.allowed_countries` | `[]` | непустой список разрешённых стран ограничивает доступ этими странами |
| `rule_feed.enabled` | `false` | загружать подписанные дополнительные правила из кешированного конверта Ed25519 |
| `rule_feed.url` | пусто | URL HTTPS-фида, используемый `tools/rules-feed.php` |
| `rule_feed.public_key` | пусто | публичный ключ Ed25519 в base64 (32 байта) |
| `rule_feed.cache_file` | пусто | локальный файл кеша, читаемый и проверяемый на пути обработки запроса |
| `rule_feed.max_rules` | `200` | максимальное число правил, принимаемых из одного конверта |
| `rule_feed.timeout` | `2` | тайм-аут обновления фида в секундах |

Держите оба списка короткими. Запись в `trusted_ips`, до которой клиент может добраться через поддельный forwarded-заголовок, — полный обход защиты; этот дефект был в 1.x и теперь покрыт тестом `IpResolverTest`.

## Ограничения частоты

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Каждая запись имеет вид `['limit' => int, 'window' => seconds]` и применяется для каждого адреса и эндпоинта. О бэкендах см. [Ограничение частоты запросов](07-Rate-Limiting.ru.md).

## Правила обнаружения

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `enabled_rules` | все четырнадцать | `sql_injection`, `xss`, `command_injection`, `path_traversal`, `file_inclusion`, `suspicious_header`, `xxe`, `ssti`, `nosql_injection`, `deserialization`, `webshell`, `header_injection`, `ssrf`, `probe_path`; неизвестное имя вызывает исключение |
| `rules.<name>.enabled` | `true` | переключатель для отдельного правила, позволяющий настраивать без правки реестра |

Баллы и шаблоны правил: [Правила обнаружения](03-Detection-Rules.ru.md).

## Репутация IP

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `ip_reputation.enabled` | `false` | репутация расходует квоту и сетевое время; включайте её осознанно |
| `ip_reputation.block_score` | `75` | `abuseConfidenceScore`, который блокирует |
| `ip_reputation.flag_score` | `25` | балл, который только записывается в журнал |
| `ip_reputation.cache_ttl` | `86400` | секунды, в течение которых кешированному ответу доверяют |
| `ip_reputation.max_age_days` | `90` | `maxAgeInDays`, передаваемый в API |
| `ip_reputation.timeout` | `2` | тайм-аут одного запроса в секундах |
| `ip_reputation.circuit_breaker.failures` | `5` | последовательные ошибки до пропуска провайдера |
| `ip_reputation.circuit_breaker.cooldown` | `120` | секунды, в течение которых сломанный провайдер пропускается |
| `ip_reputation.max_queue` | `10000` | жёсткий предел ожидающей очереди; `0` = без ограничения |
| `ip_reputation.providers[]` | `.com`, затем `.ru` | пробуются по порядку; ключи берутся из `api_key_env` |

Полное поведение, работа с квотами и порядок резервных провайдеров: [Репутация IP](04-IP-Reputation.ru.md).

## Хранилище и ограничитель частоты

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `auto_migrate` | `true` | создавать таблицы при первом использовании; в продакшене установите `false` и примените `../migrations/schema.sql` (`../config/production.php` делает это) |
| `rate_limiter` | `database` | `database` или `redis`; любое другое значение вызывает исключение |
| `redis.host`, `redis.port` | `127.0.0.1`, `6379` | подключение для `RedisRateLimiter` |
| `redis.password` | `null` | маскируется в дампе панели администратора |
| `redis.database` | `0` | индекс базы данных Redis |
| `redis.prefix` | `phpshield:rl:` | префикс ключей |

## Администрирование

| Ключ | По умолчанию | Примечания |
|---|---|---|
| `admin.enabled` | `true` | доступность панели администратора |
| `admin.username` | `admin` | имя пользователя для входа |
| `admin.password_hash` | пусто | вывод `password_hash()`; пустое значение **полностью отключает вход** |
| `admin.session_name` | `php_shield_admin` | имя cookie сессии |
| `admin.session_timeout` | `3600` | тайм-аут простоя в секундах |
| `admin.cookie_samesite` | `Strict` | `Strict`, `Lax` или `None` |
| `admin.cookie_secure` | `null` | `null` определяет значение по `$_SERVER['HTTPS']` |
| `admin.login_limit` | `5` | попытки входа с IP за окно через ограничитель частоты; путь администратора работает fail-closed при ошибках ограничителя |
| `admin.login_window` | `300` | окно ограничения частоты входа в секундах |
| `admin.totp_secret` | пусто | необязательный секрет TOTP в base32 (RFC 6238, 30 с, 6 цифр), который должен декодироваться минимум в 16 байт; принятые временные шаги одноразовые |
| `admin.allowed_ips` | пусто | список разрешённых IP панели администратора; пустой список отключён и показывает предупреждение в панели |
| `admin.reject_breached_passwords` | `false` | необязательная проверка k-анонимности Have I Been Pwned при входе администратора; требует `ext-curl` и работает fail-open при ошибках провайдера или кеша |

Панели администратора также нужны `DB_HOST`, `DB_USER`, `DB_PASS` и `DB_NAME` в окружении; отката на `root` или пустой пароль нет.

Неудачные входы администратора считаются на сервере в `php_shield_admin_login_attempts` (ключ `admin_login:<client IP>`, пять неудач → блокировка на пять минут); сессионная блокировка сохранена как дополнительная защита. Ошибка ограничителя или хранилища блокировок заставляет `authenticate()` отклонить вход и записать сбой в журнал, а не молча перейти в fail-open.

Панель администратора и `tools/reputation-worker.php` принимают `PHP_SHIELD_CONFIG`, только если его `realpath()` находится внутри корня проекта или внутри каталога, одобренного оператором через `PHP_SHIELD_CONFIG_DIR`. Недопустимое переопределение записывается в журнал и отклоняется (панель: HTTP 500; воркер: код выхода 2). См. также [Обратные прокси](09-Reverse-Proxies.ru.md) о правилах forwarded-заголовков.

## Конфигурация для продакшена

`../config/production.php` — это пресет с `mode = block`, `auto_migrate = false`, `admin.cookie_secure = true` и управляемыми через окружение `trusted_proxies`, хэшем администратора, секретом TOTP и списком разрешённых IP:

```php
$config = require 'config/production.php';
```

Эквивалентно вручную:

```php
$config = require 'config/default.php';

$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['rate_limiter'] = 'redis';
$config['trusted_ips'] = ['10.20.0.0/24'];          // your own network, nothing else
$config['trusted_proxies'] = ['10.0.0.5'];          // exactly the proxies in front of PHP
$config['ip_reputation'] = array_merge($config['ip_reputation'], [
    'enabled' => true,
]);
$config['admin']['password_hash'] = getenv('PHP_SHIELD_ADMIN_HASH');
$config['admin']['totp_secret'] = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');
$config['admin']['allowed_ips'] = ['10.20.0.0/24'];
```

Ключи никогда не хранятся в файле: `api_key_env` указывает имя переменной окружения, а хэш пароля берётся из окружения или файла вне корневого каталога сайта.
