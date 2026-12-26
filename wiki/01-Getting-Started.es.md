# Primeros pasos
[English](01-Getting-Started.md) · [Русский](01-Getting-Started.ru.md) · [Deutsch](01-Getting-Started.de.md) · **Español** · [中文](01-Getting-Started.zh.md) · [हिन्दी](01-Getting-Started.hi.md)

## Requisitos

| Requisito | Por qué |
|---|---|
| PHP 8.5.14+ | requiere PHP 8.5.14, la CI ejecuta PHP 8.5.14 |
| `ext-json` | escaneo de payloads, contexto de incidentes, respuestas del panel |
| `ext-mbstring` | inspección de payloads segura para multibyte |
| `ext-mysqli` (opcional) | almacén de bloqueos MySQL, limitador de tasa de base de datos, panel |
| `ext-redis` (opcional) | limitador de tasa Redis para tráfico concurrente |
| `ext-curl` (opcional) | reputación de AbuseIPDB.com / AbuseIPDB.ru y consultas de contraseñas filtradas en Have I Been Pwned |

## Instalación

```bash
composer require paulmann/php-shield
```

¿No hay MySQL? Construya el shield a partir de componentes y suministre su propio `BlockStoreInterface` y
`RateLimiterInterface`: la detección, los encabezados y las estadísticas siguen funcionando sin base de datos:

```php
$shield = ShieldFactory::createWithComponents($blockStore, $myRateLimiter, $config);
```

## Una primera solicitud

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

Ejecútelo así durante unos días. No se bloquea nada; todo lo sospechoso se registra en
`php_shield_incidents` con el nombre de la regla, la puntuación y el campo. Esa tabla es la entrada para su
ajuste.

## El array de decisión

| Clave | Tipo | Significado |
|---|---|---|
| `blocked` | bool | ¿puede continuar la solicitud? |
| `status` | int | estado HTTP que se enviará (403, 429 o 200) |
| `reason` | string | código legible por máquina, véase abajo |
| `detail` | string | explicación legible por humanos, segura para registrar en un log |
| `score` | int | puntuación acumulada de los hallazgos |
| `findings` | string[] | nombres de reglas, o `ip_reputation:<provider>` |

Motivos: `ip_blocked`, `too_many_failures`, `rate_limited`, `ip_reputation`, `threat_detected`,
`challenge_required`, `suspicious_user_agent`, `spoofed_crawler`, `country_blocked`.

`isRequestAllowed()` devuelve la misma decisión reducida a un booleano.

## Orden de las comprobaciones

El orden es fijo e intencional: una comprobación barata nunca se ejecuta después de una costosa:

1. interruptor maestro `enabled` → permitir;
2. dirección de confianza → permitir, nunca se bloquea, nunca se cuenta;
3. bloqueo activo → denegar 403 `ip_blocked`;
4. política de países GeoIP (cuando está activada) → denegar 403 `country_blocked` o challenge;
5. verificación de rastreadores (cuando está activada) → denegar 403 `spoofed_crawler` o challenge;
6. contador de intentos fallidos por encima de `max_failed_attempts` → bloquear una vez, denegar 403;
7. límites de tasa → denegar 429 `rate_limited` (registrado en `monitor`);
8. reputación de IP → bloquear, registrar o ignorar;
9. `whitelisted_paths` (rutas canónicas estrictas) → omitir los pasos 10–11;
10. escaneo de payload (GET, POST, `REQUEST_URI`) → puntuar, registrar, bloquear, permitir;
11. escaneo de encabezados (User-Agent) → registrar o bloquear;
12. permitir.

## Dónde va el estado

Con MySQL las tablas se crean en el primer uso (`auto_migrate`). En producción aplique
`../migrations/schema.sql` una vez y establezca `auto_migrate` en `false`, para que no se ejecute DDL en la ruta de la solicitud.
Lista de tablas y SQL de mantenimiento: [Estado y almacenamiento](06-State-and-Storage.es.md).

## Próximos pasos

1. Lea [Referencia de configuración](02-Configuration.es.md) y establezca `trusted_ips` y `trusted_proxies`.
2. Ajuste con [Reglas de detección](03-Detection-Rules.es.md).
3. Añada reputación: [Reputación de IP](04-IP-Reputation.es.md).
4. Cambie de modo deliberadamente: [Modos y duración de los bloqueos](05-Modes-and-Blocks.es.md).
5. Antes de producción: [Lista de verificación para producción](10-Production-Checklist.es.md).
