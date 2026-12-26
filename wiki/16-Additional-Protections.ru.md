# Дополнительные защиты
[English](16-Additional-Protections.md) · **Русский** · [Deutsch](16-Additional-Protections.de.md) · [Español](16-Additional-Protections.es.md) · [中文](16-Additional-Protections.zh.md) · [हिन्दी](16-Additional-Protections.hi.md)

Требуется PHP 8.5.14+. Эти слои дополняют межсетевой экран запросов и по умолчанию отключены, если не указано иное.

## Блокировка стран GeoIP

`GeoIp\CsvCountryResolver` читает UTF-8 CSV со строками `CIDR,ISO3166` (заголовок допускается; например, нормализованный экспорт данных MaxMind GeoLite2 Country) и выполняет бинарный поиск для IPv4 и IPv6. Разобранные диапазоны кешируются внутри процесса по пути, mtime и размеру, поэтому повторные вызовы `ShieldFactory::create()` в одном воркере не заново разбирают базу.

```php
$config['geoip'] = [
    'enabled' => true,
    'database_path' => '/etc/php-shield/geoip.csv',
    'blocked_countries' => ['RU'],
    'allowed_countries' => [], // when non-empty, only these countries pass
];
```

`Shield::inspect()` проверяет разрешённую страну после активных блокировок и до проверок краулеров/неудачных попыток. В режиме `monitor` событие журналируется один раз за окно; `challenge` возвращает `403 challenge_required`; `block` возвращает `403 country_blocked`. Неизвестные адреса и страны работают fail-open. Формат CSV намеренно простой и не выполняет сетевых запросов в пути запроса.

## Проверка краулеров по FCrDNS

`crawler_verification.enabled` проверяет заявленные User-Agent Googlebot, Bingbot, YandexBot, Baidu, DuckDuckBot, Applebot и краулеров превью соцсетей с помощью прямого подтверждения обратного DNS (FCrDNS). Результаты кешируются в кеше репутации на `crawler_verification.cache_ttl` секунд. По умолчанию отключено, поскольку добавляет DNS-запросы в путь запроса.

## Подписанный внешний фид правил

`Detection\RuleFeed` использует JSON-конверт, подписанный Ed25519:

```json
{
  "payload": "base64url(JSON payload)",
  "signature": "base64url(Ed25519 signature over payload bytes)"
}
```

Декодированная нагрузка — `{"rules":[{"name":"custom_rule","pattern":"/regex/i","category":"custom","score":80,"description":"..."}]}`. Имена, PCRE-шаблоны, категории, оценки (1–100), описания и `max_rules` валидируются. Путь запроса только читает и проверяет `rule_feed.cache_file`; он никогда не выполняет сетевой ввод-вывод. Обновляйте кеш из cron:

```bash
php tools/rules-feed.php
```

```php
$config['rule_feed'] = [
    'enabled' => true,
    'url' => 'https://rules.example/feed.json',
    'public_key' => getenv('PHP_SHIELD_RULE_FEED_PUBLIC_KEY'),
    'cache_file' => '/var/lib/php-shield/rules.json',
    'max_rules' => 200,
    'timeout' => 2,
];
```

Имена правил, совпадающие со встроенными, игнорируются. Отсутствующий или некорректный кеш логирует ошибку и оставляет встроенные правила активными (fail-open). Проверенные правила кешируются внутри процесса по пути, mtime и размеру; расширение `sodium` требуется, когда `rule_feed.enabled` истинно, и проверяется при создании.

## WebAuthn / passkeys

`Support\WebAuthn` — серверный верификатор для passkeys ES256 и RS256. Он строит параметры создания/аутентификации, проверяет объекты регистрационной аттестации (данные клиента, хеш RP ID, флаги UP/AT, идентификатор учётных данных, ключ COSE) с ограничениями глубины CBOR и размера нагрузки, а также проверяет утверждения, включая origin, challenge, подпись и счётчик подписей.

```php
use Deynekin\PhpShield\Support\WebAuthn;

$challenge = WebAuthn::base64UrlEncode(random_bytes(32));
$options = WebAuthn::authenticationOptions('admin.example.test', $challenge, $credentialIds);

$counter = WebAuthn::verifyAssertion(
    $response['clientDataJSON'],
    $response['authenticatorData'],
    $response['signature'],
    $storedPublicKey,
    $challenge,
    'https://admin.example.test',
    'admin.example.test',
    $storedCounter
);

if ($counter === null) {
    throw new RuntimeException('Passkey authentication failed');
}
```

Attestation statements при регистрации не валидируются; сохраняйте учётные данные только после аутентифицированного действия администратора. Отклоняйте неизвестные идентификаторы учётных данных и обновляйте сохранённый счётчик подписей после каждого успешного утверждения.

## Исходящий транспорт с фиксацией SSRF

`Ip\SsrfGuard` проверяет схему (`http`/`https`), порты (80/443), отклоняет учётные данные, разрешает имена хостов и отклоняет loopback, приватные, link-local, metadata, multicast и зарезервированные диапазоны IPv4/IPv6. `CurlTransport` один раз разрешает адрес назначения и фиксирует проверенные публичные адреса через `CURLOPT_RESOLVE`, отключает прокси из окружения, требует HTTPS, отключает редиректы, проверяет имена/значения заголовков и включает проверку TLS.

## Помощники паролей и проверка утекших паролей

`Support\PasswordPolicy` обеспечивает проверку длины, классов символов, распространённых паролей и имени пользователя; `Support\PasswordHasher` предпочитает Argon2id. `ThreatIntel\BreachedPasswordChecker` выполняет k-анонимный поиск по диапазону Have I Been Pwned (за пределы процесса уходит только пятисимвольный префикс SHA-1). Проверка HIBP по умолчанию отключена (`admin.reject_breached_passwords`) и работает fail-open при ошибках провайдера или кеша, при этом возвращая ответ провайдера, когда он доступен.

## Сканер malware / webshell

`Scanner\MalwareScanner` сканирует файлы семейства PHP в режиме только чтения на имена webshell, обфусцированный `eval`, выполнение суперглобалов, записи загрузок и опасные шаблоны `preg_replace /e`; символические ссылки и файлы размером более 2 МБ пропускаются.

```bash
php tools/malware-scan.php /var/www/app
php tools/malware-scan.php /var/www/app --json --ext=php,phtml --exclude=vendor
```

Коды выхода: `0` — находок нет, `1` — находки, `2` — ошибка использования или некорректный путь. Это слой на основе сигнатур, а не замена мониторингу целостности файлов или реагированию на инциденты.

## Канонический `whitelisted_paths`

Пути из белого списка пропускают сканирование нагрузки и заголовков только при точном совпадении или совпадении с wildcard `*`, при этом ограничения частоты, блокировки, GeoIP, проверка краулеров и репутация продолжают работать. Сопоставление намеренно строгое: закодированные (`%`), с dot-сегментами (`..`), повторными слешами, обратным слешем, управляющими символами и не в origin-form URI никогда не попадают в белый список и продолжают сканироваться.
