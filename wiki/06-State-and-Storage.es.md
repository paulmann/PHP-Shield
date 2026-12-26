# Estado y almacenamiento
[English](06-State-and-Storage.md) · [Русский](06-State-and-Storage.ru.md) · [Deutsch](06-State-and-Storage.de.md) · **Español** · [中文](06-State-and-Storage.zh.md) · [हिन्दी](06-State-and-Storage.hi.md)

`Middleware\SecurityMiddleware` posee el estado y nada más: bloqueos, la bitácora de incidentes,
contadores de intentos fallidos, limpieza y estadísticas. Nunca escanea un payload: ese es el trabajo de la capa
de decisión (ADR-005).

Se accede a él a través del shield:

```php
$state = $shield->middleware();
```

## Bloqueos

```php
$state->isIpBlocked('203.0.113.5');

$state->blockIp('203.0.113.5', 'scanner', $state::SEVERITY_HIGH);   // temporary, lifetime from severity
$state->blockPermanently('203.0.113.5', 'manual decision');          // operator only
$state->unblockIp('203.0.113.5');

$state->activeBlocks(50);      // the 50 newest active blocks, for a dashboard or a CLI report
```

Un bloqueo temporal con una duración no positiva nunca se vuelve permanente: `blockIp()` lo ignora cuando
`block_duration` es `0`, `AdminDashboard::blockIp()` aplica el valor predeterminado de 3600 s, y
`MysqlBlockStore::block()` aplica el mismo valor predeterminado de 3600 s para un bloqueo temporal sin una duración
utilizable. Solo un bloqueo `permanent` explícito no recibe expiración.

## Intentos fallidos

```php
$state->recordFailedAttempt('203.0.113.5');   // call it from your login handler
$state->failedAttempts('203.0.113.5');
$state->clearFailedAttempts('203.0.113.5');   // after a successful login
```

Al alcanzar `max_failed_attempts` (25), la siguiente solicitud se bloquea una vez y el contador se limpia.

## Incidentes

```php
$state->recordIncident('203.0.113.5', 'login_bruteforce', 'Ten failed logins', 'high', ['endpoint' => '/login'], $userId);
$state->recentIncidentCount('203.0.113.5', 600);   // last 10 minutes
$state->recentIncidents(50);
```

El argumento `context` se redacta con `Support\PayloadRedactor` antes del almacenamiento (claves sensibles,
objetos, profundidad, longitud de cadenas y límites de elementos de array), y se codifica en JSON sustituyendo el UTF-8 inválido,
así que un payload binario no puede convertir el manejo de amenazas en un `JsonException` fatal (ese fue
un defecto de 1.x) y las credenciales no se filtran en la bitácora.

## Estadísticas y mantenimiento

```php
$stats = $state->stats();   // totals by type and severity, top addresses, active block count
$state->cleanup(30);        // retention in days: expired blocks, old incidents, stale counters/admin failures
```

Programe ambos tipos de limpieza: `cleanup()` para las tablas del shield y
`DatabaseRateLimiter::prune()` para la tabla de límites de tasa.

```sql
DELETE FROM php_shield_ip_blocks        WHERE block_type = 'temporary' AND expires_at <= NOW();
DELETE FROM php_shield_incidents        WHERE occurred_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
DELETE FROM php_shield_failed_attempts  WHERE last_attempt_at < DATE_SUB(NOW(), INTERVAL 1 DAY);
DELETE FROM php_shield_admin_login_attempts WHERE last_failure_at < DATE_SUB(NOW(), INTERVAL 1 DAY) AND (locked_until IS NULL OR locked_until < NOW());
DELETE FROM php_shield_rate_counters    WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
DELETE FROM php_shield_ip_reputation    WHERE expires_at <= NOW();
```

## Tablas

| Tabla | Contenido |
|---|---|
| `php_shield_ip_blocks` | bloqueos temporales y permanentes, con `severity`, `reason` y `expires_at` |
| `php_shield_incidents` | la bitácora: tipo, severidad, descripción, contexto JSON, dirección, id de usuario |
| `php_shield_failed_attempts` | contadores por dirección con la hora del último intento |
| `php_shield_admin_login_attempts` | contador de fallos de inicio de sesión de administración del lado del servidor, último fallo y `locked_until` con clave `admin_login:<client IP>` |
| `php_shield_totp_counters` | paso de tiempo TOTP aceptado más alto por SHA-256 del secreto de administración; hace los códigos de un solo uso |
| `php_shield_reputation_queue` | direcciones en espera de consulta a AbuseIPDB (modo async), con intentos y `next_attempt_at` |
| `php_shield_rate_counters` | cubos de ventana deslizante: una fila por clave de límite de tasa e inicio de ventana, con el número de aciertos; el cubo anterior se pondera en la lectura |
| `php_shield_ip_reputation` | respuestas de reputación en caché con su expiración |

El esquema es `../migrations/schema.sql`. Las tablas se crean en el primer uso mientras `auto_migrate` es
`true`; en producción aplique el esquema una vez y establezca `auto_migrate` en `false` (o use
`../config/production.php`), para que no se ejecute DDL en la ruta de la solicitud. La tabla 2.1
`php_shield_rate_limit` ya no se escribe y se puede eliminar después de actualizar.

## Interfaces de almacenamiento

| Interfaz | Propósito |
|---|---|
| `Storage\BlockStoreInterface` | bloqueos, incidentes, estadísticas: lo mínimo que debe hacer un almacén de estado |
| `Storage\FailedAttemptStoreInterface` | opcional: contadores y escalada |
| `Storage\MaintenanceStoreInterface` | opcional: limpieza de retención y poda |
| `Storage\AdminLoginStoreInterface` | opcional: contador persistente de fallos de administración, bloqueo y limpieza |
| `Storage\TotpReplayStoreInterface` | opcional: contador atómico del TOTP más alto usado por secreto |

Un almacén personalizado mínimo implementa solo la primera y el shield se degrada con gracia: los contadores y la
limpieza simplemente dejan de estar disponibles. La ruta de administración recurre al bloqueo de sesión/contador TOTP
cuando faltan las interfaces persistentes opcionales; `MysqlBlockStore` las implementa todas.

```php
$shield = ShieldFactory::createWithComponents($blockStore, $rateLimiter, $config);
```

Un almacén personalizado debe respetar el contrato del reloj: comparar y calcular expiraciones en SQL
(`NOW()`, `DATE_ADD`, `DATE_SUB`), nunca con `date()` en PHP.
