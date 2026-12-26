# Actualización
[English](12-Upgrading.md) · [Русский](12-Upgrading.ru.md) · [Deutsch](12-Upgrading.de.md) · **Español** · [中文](12-Upgrading.zh.md) · [हिन्दी](12-Upgrading.hi.md)

## Actualización de 2.2.1 a 3.0.0

3.0.0 es una versión de tiempo de ejecución con cambios incompatibles: **se requiere PHP 8.5.14+** (`composer.json` requiere `php >= 8.5.14`, la CI ejecuta PHP 8.5.14). Las instalaciones de PHP 8.1–8.5.13 deben actualizarse primero.

1. No se introdujo ningún cambio obligatorio de esquema más allá de 2.2.1; aplique `../migrations/schema.sql` si aún no lo ha hecho.
2. Revise los nuevos bloques de configuración opcionales: `blocked_ranges`, `whitelisted_paths`, `crawler_verification`, `geoip`, `rule_feed` y `admin.reject_breached_passwords`. Están desactivados/vacíos por defecto.
3. `whitelisted_paths` ahora solo coincide con rutas canónicas en forma de origen; las URI codificadas, con segmentos de punto, barras repetidas o mal formadas siguen pasando por el análisis de payload/encabezados. Vuelva a comprobar las entradas existentes.
4. `CurlTransport` ahora resuelve y fija direcciones de destino públicas, desactiva los proxies del entorno, exige HTTPS y valida los encabezados. Los transportes salientes personalizados que no sean `CurlTransport` deben aplicar reglas SSRF equivalentes.
5. Para usar el feed de reglas firmado, establezca `rule_feed.public_key`/`url`/`cache_file` y ejecute `php tools/rules-feed.php` desde cron; el camino de la solicitud solo verifica el archivo de caché.
6. Para usar el bloqueo de países GeoIP, proporcione un CSV de filas `CIDR,ISO3166` y active `geoip`; los países desconocidos fallan en abierto.
7. `Support\WebAuthn` y `tools/malware-scan.php` son componentes adicionales y no alteran el comportamiento existente del inicio de sesión de admin.

## Actualización de 2.2.0 a 2.2.1

2.2.1 es una versión de seguridad compatible hacia atrás; incluye todas las correcciones de auditoría V-01…V-14.

1. Aplique `../migrations/schema.sql` cuando `auto_migrate = false`: añade
   `php_shield_admin_login_attempts` (bloqueo de admin del lado del servidor) y `php_shield_totp_counters`
   (pasos TOTP de un solo uso). `php_shield_rate_counters` no necesita cambios DDL; el limitador ahora escribe
   una fila por clave/cubo de ventana y las filas antiguas se ignoran y se podan con normalidad. El worker ahora necesita
   `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` explícitos y no vacíos.
2. Los bloqueos existentes registrados con una grafía IPv6 con asignación IPv4 (`::ffff:1.2.3.4`) ya no coinciden
   con la nueva clave canónica `1.2.3.4`. Revise las filas activas con el SELECT de `../migrations/schema.sql`
   y fusiónelas/vuélvalas a añadir bajo la clave IPv4 con puntos; los incidentes históricos pueden permanecer tal como se registraron.
3. Compruebe `trusted_ips`: las entradas inválidas, `0.0.0.0`/`::` sin máscara y los rangos `/0` ahora lanzan
   `ConfigurationException`. `trusted_proxies` ya lo aplicaba en 2.2.
4. Quienes llaman a `inspect()` ahora reciben `findings => ['security_policy_violation']` por defecto en lugar
   de nombres de reglas. Establezca `'expose_findings' => true` solo si quien llama depende de los nombres antiguos; el
   diario de incidentes siempre tiene los nombres detallados.
5. Si `PHP_SHIELD_CONFIG` apunta fuera del proyecto, establezca `PHP_SHIELD_CONFIG_DIR` en su directorio permitido
   o muévalo dentro del proyecto. Las sobrescrituras inválidas se rechazan (admin 500, worker 2).
6. `admin.totp_secret` se valida en la construcción (base32 válido, ≥16 bytes decodificados). Los fallos de inicio de sesión
   de admin ahora también se persisten en el servidor (sobreviven a la pérdida de sesión), los códigos TOTP son de un solo uso
   y un limitador/bloqueo de inicio de sesión no disponible deniega el inicio de sesión con 503. Configure monitorización para ese
   camino fail-closed deliberado del admin; las solicitudes de visitantes siguen siendo fail-open.
7. La limitación de tasa es ahora una ventana deslizante ponderada de dos cubos (filas de cubos MySQL; hash Lua atómico
   en Redis). Las claves de cadena de Redis de versiones anteriores se descartan en el primer uso. No se requiere ningún
   cambio de configuración.

## Actualización de 2.1 a 2.2

2.2 es compatible hacia atrás; no se requieren rupturas de API.

1. Aplique `../migrations/schema.sql`: el limitador de base de datos ahora usa `php_shield_rate_counters`
   (contador atómico de ventana fija). La tabla de 2.1 `php_shield_rate_limit` ya no se escribe y puede
   eliminarse tras verificar que la nueva tabla está en su sitio. Si `auto_migrate` es `true`, la nueva tabla se
   crea automáticamente.
2. `public/admin/index.php` ahora requiere `DB_HOST`, `DB_USER`, `DB_PASS` y `DB_NAME` en el
   entorno — el respaldo `root`/contraseña vacía ha desaparecido.
3. Opcional: establezca `admin.allowed_ips`, `admin.totp_secret` y revise `admin.login_limit` /
   `admin.login_window`; véase `../config/production.php` para un preset.
4. La detección ahora analiza nombres de parámetros, cuerpos/JSON sin procesar (`scan_raw_body`), encabezados adicionales
   (`scan_headers`) y decodifica los payloads hasta tres veces; ejecute en `monitor` durante un día si su tráfico
   tiene JSON o encabezados inusuales y ajuste `scan_headers` si es necesario.
5. `trusted_proxies` ahora rechaza CIDR inválidos y rangos comodín (`0.0.0.0/0`, `::/0`) con
   `ConfigurationException`; corrija cualquier entrada de ese tipo antes de desplegar.

## Actualización desde SecurityMiddleware 1.x

2.0 es una ruptura deliberada. El nombre del paquete cambió, el motor de decisión se trasladó a su propia clase y
la clase de estado perdió la capacidad de detectar. Todo lo que sigue es mecánico salvo el último punto.

## Qué cambió

| 1.x | 2.0 |
|---|---|
| paquete `deynekin/security-middleware` | paquete `paulmann/php-shield`, espacio de nombres `Deynekin\PhpShield\` |
| `SecurityMiddleware::isRequestAllowed()` decidía | `Middleware\Shield::inspect()` decide; `isRequestAllowed()` permanece como fachada booleana |
| una clase detectaba y almacenaba | `Shield` detecta, `SecurityMiddleware` almacena (ADR-005) |
| `ShieldFactory::create()` devolvía el middleware | devuelve `Shield`; `createWithComponents()` no necesita MySQL |
| duración fija de bloqueo para una puntuación alta | duraciones basadas en la severidad |
| `BlockStoreInterface::block($ip, $reason)` | `block($ip, $reason, $severity)`; `countIncidents()` y `getRecentIncidents()` son obligatorios |
| el `mode` predeterminado era `block`, `trusted_ips` cubría rangos privados | predeterminado `monitor`, solo loopback |
| — | reputación de AbuseIPDB.com / AbuseIPDB.ru |

## Migrar el punto de entrada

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

Si solo necesita el booleano, `$shield->isRequestAllowed($request, $server)` sigue existiendo — pero pierde
el motivo, que es lo que necesita cuando un usuario se queja.

## Migrar llamadas de estado

```php
// 1.x
$middleware->blockIp($ip, 'scanner');
// 2.0
$shield->middleware()->blockIp($ip, 'scanner', SecurityMiddleware::SEVERITY_HIGH);
```

`recordIncident()`, `recordFailedAttempt()`, `activeBlocks()`, `stats()` y `cleanup()` se trasladaron al
objeto de estado sin cambios. Las constantes de severidad viven en `Middleware\SecurityMiddleware`
(`SEVERITY_LOW`, `SEVERITY_MEDIUM`, `SEVERITY_HIGH`, `SEVERITY_CRITICAL`).

## Migrar un almacén personalizado

Implemente la nueva firma y los dos métodos obligatorios de incidentes:

```php
public function block(string $ip, string $reason, string $severity = 'medium'): void;
public function countIncidents(string $ip, int $seconds): int;
public function getRecentIncidents(int $limit): array;
```

Las capacidades opcionales siguen siendo opcionales: `FailedAttemptStoreInterface` y `MaintenanceStoreInterface`.
Un almacén que implementa solo `BlockStoreInterface` sigue funcionando — sencillamente no están disponibles
los contadores ni la limpieza.

## Migración de esquema

`auto_migrate` añade la columna `severity` y las dos tablas nuevas. En producción, aplique
`../migrations/schema.sql` y mantenga `auto_migrate = false`. La deriva entre el DDL en tiempo de ejecución y el
archivo de esquema (F-15) está corregida, de modo que ambas vías producen el mismo conjunto de tablas.

## Lo único que debe cambiarse deliberadamente

El modo predeterminado ahora es `monitor`, y `trusted_ips` ya no exime los rangos privados. Un despliegue
que dependía de los valores predeterminados antiguos parecerá «dejar de bloquear»:

1. ejecute en `monitor` durante unos días y lea el diario;
2. establezca `trusted_ips` en las redes en las que realmente confía — nada más amplio;
3. cambie a `block`.

Esa es la secuencia prevista: los valores predeterminados de 1.x o bloqueaban a usuarios reales o eximían redes enteras,
y ambos son defectos, no características.
