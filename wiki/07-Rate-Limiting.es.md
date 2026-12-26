# Limitación de tasa
[English](07-Rate-Limiting.md) · [Русский](07-Rate-Limiting.ru.md) · [Deutsch](07-Rate-Limiting.de.md) · **Español** · [中文](07-Rate-Limiting.zh.md) · [हिन्दी](07-Rate-Limiting.hi.md)

Un límite de tasa responde a una pregunta diferente que la detección: no «¿es hostil este payload?» sino «¿se
comporta esta dirección como una máquina?». Ambos limitadores implementan `RateLimiting\RateLimiterInterface`, así que se puede
conectar un limitador existente.

## Valores predeterminados

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Cada ventana se comprueba por dirección **y** por endpoint, así que un proyecto que pasa un nombre de endpoint específico
a `inspect()` obtiene presupuestos separados para `/login` y `/api/search`.

## Los dos backends

| Backend | Mecanismo | Punto fuerte | Punto débil |
|---|---|---|---|
| `DatabaseRateLimiter` | ventana deslizante ponderada de dos cubos sobre `php_shield_rate_counters`: una fila atómica `INSERT ... ON DUPLICATE KEY UPDATE` por clave y cubo de ventana; el cubo anterior se pondera por el tiempo restante de la ventana actual | sin servicio adicional, sobrevive a reinicios, evita la ráfaga en el límite de la ventana fija; una fila por clave por ventana | la lectura posterior al incremento puede retrasarse respecto a una solicitud concurrente y la ponderación es una aproximación, no un registro exacto de marcas de tiempo |
| `RedisRateLimiter` | un único script Lua atómico actualiza un hash por clave de limitador (`w` inicio de ventana, `c` aciertos actuales, `p` aciertos anteriores) y su TTL; el cubo anterior se pondera mediante `SlidingWindowCounter` | atómico, rápido, misma semántica de ventana deslizante que MySQL, las claves antiguas en formato de cadena se descartan de forma segura | un servicio más; los fallos del frontend siguen fallando en abierto si Redis no es accesible |

Elija el limitador de base de datos para tráfico bajo y medio y un único nodo web. Pase a Redis en cuanto
dos workers PHP puedan aceptar solicitudes en el mismo momento y la precisión importe: que es la mayoría de los
sitios en producción. Los contadores de la base de datos se indexan por un hash cuando una clave supera 191 bytes, y se mantiene una fila
por clave por cubo de ventana en lugar de una fila por solicitud. En un límite de ventana, el recuento del cubo anterior
se pondera por la fracción restante de la ventana, así que quien llama no puede obtener una segunda
asignación completa cruzando el límite.

```php
$config['rate_limiter'] = 'redis';
$config['redis'] = ['host' => '127.0.0.1', 'port' => 6379, 'prefix' => 'phpshield:rl:'];
```

## Qué hace un límite roto

- modo `block`: la dirección se bloquea durante `rate_limit_block_duration` (300 s) y la solicitud recibe
  `429 rate_limited`;
- modo `challenge`: el mismo bloqueo y `429`;
- modo `monitor`: el evento se registra, la solicitud prosigue.

La ventana corta es intencional. Una dirección compartida detrás de un NAT de grado de operador puede producir una ráfaga legítima;
bloquear a una oficina durante una hora porque un teléfono reintentó es un fallo peor que dejar pasar
la ráfaga.

## Mantenimiento

El limitador de base de datos deja filas atrás. Pódalas según una programación:

```php
$limiter->prune();
```

o en SQL:

```sql
DELETE FROM php_shield_rate_counters WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
```

El limitador de Redis no necesita mantenimiento: las entradas expiran por sí solas.

## Falla en abierto para visitantes, falla cerrado en el inicio de sesión de administración

`allow()` es el contrato de cara al visitante: ante un error de almacenamiento, los limitadores integrados registran el problema
y devuelven true. `allowStrict()` (de `StrictRateLimiterInterface`) permite que el error del backend aflore;
`AdminDashboard` lo usa para la limitación de inicio de sesión, registra la caída y rechaza el inicio de sesión, y
`public/admin/index.php` responde 503. Los limitadores personalizados que solo implementan `RateLimiterInterface`
siguen funcionando; lanzar una excepción desde `allow()` también se captura y se trata como falla cerrado en la ruta de administración.

## Notas de ajuste

| Síntoma | Causa probable | Qué cambiar |
|---|---|---|
| Las páginas legítimas obtienen `429` | el límite por minuto está por debajo del recuento propio de activos/subpeticiones de la página | suba `minute.limit` o excluya las rutas estáticas de `inspect()` |
| Un solo cliente inunda y el contador apenas se mueve | la dirección es un proxy de muchos usuarios | ponga el proxy en `trusted_proxies`, para que se use la dirección del cliente |
| El límite nunca se activa | `rate_limiter` es `database` y falta la tabla (`auto_migrate` desactivado, esquema no aplicado) | aplique `../migrations/schema.sql` |
| Los contadores se reinician al desplegar | cambió el prefijo de Redis, o Redis se vació | mantenga `redis.prefix` estable |
