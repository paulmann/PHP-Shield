# Referencia de configuración
[English](02-Configuration.md) · [Русский](02-Configuration.ru.md) · [Deutsch](02-Configuration.de.md) · **Español** · [中文](02-Configuration.zh.md) · [हिन्दी](02-Configuration.hi.md)

`../config/default.php` es la referencia anotada; cada valor predeterminado de abajo se cita de él. Lea
la configuración a través de `Support\Config`: un tipo incorrecto, un modo desconocido o un nombre de regla desconocido lanzan
`Deynekin\PhpShield\Exception\ConfigurationException` en lugar de desactivar la protección silenciosamente.

## Interruptores y modos

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `enabled` | `true` | interruptor maestro para todo el shield |
| `mode` | `monitor` | `monitor`, `challenge`, `block`; cualquier otro valor lanza una excepción |
| `enable_content_scanning` | `true` | escanear payloads GET/POST |
| `enable_header_scanning` | `true` | escanear encabezados de solicitud (User-Agent y `scan_headers`) |
| `scan_request_uri` | `true` | escanear también `REQUEST_URI`: los parámetros que nunca llegan a la aplicación igualmente llegan al servidor |
| `scan_raw_body` | `true` | escanear el cuerpo sin procesar; el JSON se desempaqueta recursivamente, quien llama puede pasarlo como quinto argumento de `inspect()` |
| `max_body_scan_bytes` | `65536` | límite duro para el escaneo del cuerpo; un `Content-Length` declarado por encima omite por completo la lectura de `php://input` |
| `scan_headers` | `HTTP_REFERER`, `HTTP_ORIGIN`, `HTTP_COOKIE`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_REAL_IP` | encabezados de solicitud adicionales comprobados con cada regla activada |
| `incident_throttle_seconds` | `600` | los hallazgos repetidos de monitor/flag de una dirección se registran como máximo una vez por ventana |

## Umbrales y duraciones

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `block_threshold` | `50` | puntuación que bloquea en modo `block` |
| `challenge_threshold` | `30` | puntuación rechazada en modo `challenge` |
| `suspicious_threshold` | `20` | se registra una vez cada 10 minutos, nunca se bloquea |
| `expose_findings` | `false` | devolver los nombres de reglas coincidentes en `findings` de la decisión; por defecto quien llama recibe el genérico `security_policy_violation` y los detalles quedan en la bitácora de incidentes |
| `block_duration` | `3600` | duración base en segundos, multiplicada por la severidad |
| `rate_limit_block_duration` | `300` | bloqueo aplicado cuando se supera un límite de tasa |
| `max_failed_attempts` | `25` | inicios de sesión fallidos antes de bloquear una dirección una vez; `0` desactiva |

`severity_block_multipliers` asigna a cada severidad un multiplicador de duración: `low` 0.5, `medium` 1.0, `high`
4.0, `critical` 12.0. Con el `block_duration` predeterminado eso son 30 minutos, 1 hora, 4 horas y 12
horas. Un bloqueo permanente nunca es automático.

## Direcciones

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `trusted_ips` | `127.0.0.1`, `::1` | toda dirección aquí omite **todas** las comprobaciones y nunca se cuenta; las entradas inválidas, `0.0.0.0`/`::` sin máscara y los rangos comodín `/0` lanzan `ConfigurationException` en la construcción |
| `trusted_proxies` | vacío | solo estas pueden establecer `X-Forwarded-For` / `X-Real-IP`; la cadena se lee de derecha a izquierda; los rangos inválidos y los comodín (`0.0.0.0/0`, `::/0`) lanzan `ConfigurationException` |
| `blocked_ranges` | vacío | IP exactas, CIDR, rangos comodín/grupo IPv4 (`192.0.2.*`, `192.0.2.[1-100]`) y rangos lineales (`192.0.2.1-192.0.2.100`), comprobados antes del almacén de bloqueos |
| `whitelisted_paths` | vacío | patrones canónicos de ruta URL (`/health`, `/api/public/*`) que omiten el escaneo de payload/encabezados; los límites de tasa, bloqueos, GeoIP, verificación de rastreadores y reputación siguen aplicándose; las rutas codificadas/con traversal/barras repetidas nunca se incluyen en la lista blanca |
| `crawler_verification.enabled` | `false` | verificar por FCrDNS a los rastreadores que se declaran como tales (añade consultas DNS a la ruta de la solicitud; los resultados se almacenan en la caché de reputación) |
| `crawler_verification.cache_ttl` | `3600` | segundos que se almacena en caché el resultado de verificación de un rastreador |
| `geoip.enabled` | `false` | activar el bloqueo de países desde un CSV GeoIP local (véase [Protecciones adicionales](16-Additional-Protections.es.md)) |
| `geoip.database_path` | vacío | CSV de filas `CIDR,ISO3166` (CIDR IPv4 e IPv6) |
| `geoip.blocked_countries` | `[]` | códigos ISO alfa-2 denegados con `403 country_blocked` (registrados en `monitor`) |
| `geoip.allowed_countries` | `[]` | una lista de permitidos no vacía restringe el acceso a estos países |
| `rule_feed.enabled` | `false` | cargar reglas adicionales firmadas desde el sobre Ed25519 en caché |
| `rule_feed.url` | vacío | URL HTTPS del feed que usa `tools/rules-feed.php` |
| `rule_feed.public_key` | vacío | clave pública Ed25519 en base64 (32 bytes) |
| `rule_feed.cache_file` | vacío | archivo de caché local que se lee y verifica en la ruta de la solicitud |
| `rule_feed.max_rules` | `200` | máximo de reglas aceptadas de un sobre |
| `rule_feed.timeout` | `2` | tiempo de espera de actualización del feed en segundos |

Mantenga ambas listas cortas. Una entrada de `trusted_ips` a la que un cliente pueda llegar mediante un encabezado reenviado
falsificado es un bypass completo: ese defecto existió en 1.x y ahora está cubierto por `IpResolverTest`.

## Límites de tasa

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Cada entrada es `['limit' => int, 'window' => seconds]` y se aplica por dirección y endpoint. Véase
[Limitación de tasa](07-Rate-Limiting.es.md) para los backends.

## Reglas de detección

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `enabled_rules` | las catorce | `sql_injection`, `xss`, `command_injection`, `path_traversal`, `file_inclusion`, `suspicious_header`, `xxe`, `ssti`, `nosql_injection`, `deserialization`, `webshell`, `header_injection`, `ssrf`, `probe_path`; un nombre desconocido lanza una excepción |
| `rules.<name>.enabled` | `true` | interruptor por regla para ajustar sin editar el registro |

Puntuaciones y patrones de las reglas: [Reglas de detección](03-Detection-Rules.es.md).

## Reputación de IP

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `ip_reputation.enabled` | `false` | la reputación consume cuota y tiempo de red; actívela deliberadamente |
| `ip_reputation.block_score` | `75` | `abuseConfidenceScore` que bloquea |
| `ip_reputation.flag_score` | `25` | puntuación que solo se registra |
| `ip_reputation.cache_ttl` | `86400` | segundos que se confía en una respuesta en caché |
| `ip_reputation.max_age_days` | `90` | `maxAgeInDays` enviado a la API |
| `ip_reputation.timeout` | `2` | tiempo de espera por solicitud en segundos |
| `ip_reputation.circuit_breaker.failures` | `5` | errores consecutivos antes de omitir un proveedor |
| `ip_reputation.circuit_breaker.cooldown` | `120` | segundos que se omite el proveedor averiado |
| `ip_reputation.max_queue` | `10000` | límite duro de la cola de espera; `0` = ilimitada |
| `ip_reputation.providers[]` | `.com`, luego `.ru` | se prueban en orden; las claves vienen de `api_key_env` |

Comportamiento completo, gestión de cuota y la escalera de respaldo: [Reputación de IP](04-IP-Reputation.es.md).

## Almacenamiento y limitador de tasa

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `auto_migrate` | `true` | crear tablas en el primer uso; establezca `false` en producción y aplique `../migrations/schema.sql` (`../config/production.php` hace esto) |
| `rate_limiter` | `database` | `database` o `redis`; cualquier otro valor lanza una excepción |
| `redis.host`, `redis.port` | `127.0.0.1`, `6379` | conexión para `RedisRateLimiter` |
| `redis.password` | `null` | enmascarada en el volcado del panel |
| `redis.database` | `0` | índice de base de datos de Redis |
| `redis.prefix` | `phpshield:rl:` | prefijo de clave |

## Administración

| Clave | Valor predeterminado | Notas |
|---|---|---|
| `admin.enabled` | `true` | disponibilidad del panel |
| `admin.username` | `admin` | nombre de inicio de sesión |
| `admin.password_hash` | vacío | salida de `password_hash()`; vacío **desactiva el inicio de sesión por completo** |
| `admin.session_name` | `php_shield_admin` | nombre de la cookie de sesión |
| `admin.session_timeout` | `3600` | tiempo de espera por inactividad en segundos |
| `admin.cookie_samesite` | `Strict` | `Strict`, `Lax` o `None` |
| `admin.cookie_secure` | `null` | `null` decide según `$_SERVER['HTTPS']` |
| `admin.login_limit` | `5` | intentos de inicio de sesión por IP por ventana a través del limitador; la ruta de administración falla cerrado ante errores del limitador |
| `admin.login_window` | `300` | ventana de limitación de inicio de sesión en segundos |
| `admin.totp_secret` | vacío | secreto TOTP base32 opcional (RFC 6238, 30 s, 6 dígitos) que debe decodificarse a al menos 16 bytes; los pasos de tiempo aceptados son de un solo uso |
| `admin.allowed_ips` | vacío | lista blanca de IP del panel; vacío está desactivado y muestra un aviso en el panel |
| `admin.reject_breached_passwords` | `false` | comprobación opcional de k-anonimidad de Have I Been Pwned en el inicio de sesión de administración; necesita `ext-curl` y falla en abierto ante errores del proveedor o de la caché |

El panel también necesita `DB_HOST`, `DB_USER`, `DB_PASS` y `DB_NAME` en el entorno; no hay
respaldo a `root` ni a una contraseña vacía.

Los inicios de sesión de administración fallidos se cuentan del lado del servidor en `php_shield_admin_login_attempts` (clave
`admin_login:<client IP>`, cinco fallos → bloqueo de cinco minutos); el bloqueo de sesión se mantiene como
defensa en profundidad. Un error del limitador o del almacén de bloqueos hace que `authenticate()` rechace el inicio de sesión y registre
la caída en lugar de fallar en abierto silenciosamente.

El panel y `tools/reputation-worker.php` aceptan `PHP_SHIELD_CONFIG` solo si su
`realpath()` está dentro de la raíz del proyecto o dentro de un directorio aprobado por el operador nombrado por
`PHP_SHIELD_CONFIG_DIR`. Una anulación inválida se registra y se rechaza (administración: HTTP 500; worker:
código de salida 2). Véase también [Proxies inversos](09-Reverse-Proxies.es.md) para las reglas de encabezados reenviados.

## Una configuración con forma de producción

`../config/production.php` es un preset con `mode = block`, `auto_migrate = false`,
`admin.cookie_secure = true`, y `trusted_proxies`, hash de administración, secreto TOTP y
lista blanca controlados por el entorno:

```php
$config = require 'config/production.php';
```

Equivalentemente, a mano:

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

Las claves nunca viven en el archivo: `api_key_env` nombra una variable de entorno, y el hash de contraseña proviene
del entorno o de un archivo fuera del document root.
