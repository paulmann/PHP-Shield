# Modos y duración de los bloqueos
[English](05-Modes-and-Blocks.md) · [Русский](05-Modes-and-Blocks.ru.md) · [Deutsch](05-Modes-and-Blocks.de.md) · **Español** · [中文](05-Modes-and-Blocks.zh.md) · [हिन्दी](05-Modes-and-Blocks.hi.md)

## Los tres modos

| Modo | Hallazgo grave | Hallazgo sospechoso | Límite de tasa |
|---|---|---|---|
| `monitor` | registrado | registrado una vez cada 10 minutos | registrado |
| `challenge` | `403 challenge_required`, sin bloqueo | registrado | bloqueo + `429` |
| `block` | bloqueo por la duración de la severidad + `403` | registrado | bloqueo + `429` |

`monitor` es el valor predeterminado a propósito: la detección por firmas necesita ajuste por aplicación, y un firewall
que empieza en modo `block` enseña a los operadores a desactivarlo.

`challenge` rechaza la solicitud sin recordar la dirección: útil cuando la misma dirección NAT
sirve a muchos usuarios legítimos y no se desea ningún bloqueo.

## Duración del bloqueo

Duración = `block_duration` × `severity_block_multipliers[severity]`:

| Severidad | Multiplicador | Duración predeterminada (`block_duration` = 3600) |
|---|---|---|
| `low` | 0.5 | 30 minutos |
| `medium` | 1.0 | 1 hora |
| `high` | 4.0 | 4 horas |
| `critical` | 12.0 | 12 horas |

La severidad proviene del hallazgo: una puntuación de regla `critical` más reputación produce `critical`, un solo
encabezado sospechoso produce `low`. Los bloqueos por límite de tasa usan su propia ventana corta,
`rate_limit_block_duration` (300 s), así que una ráfaga procedente de una dirección compartida o NAT no puede dejar fuera a una oficina
durante una hora.

Las expiraciones las calcula la base de datos (`NOW()`, `DATE_ADD`), nunca PHP. Por lo tanto, una diferencia de zona horaria entre PHP y MySQL
no puede hacer que un bloqueo recién creado expire al instante: ese defecto existió en 1.x (ADR-009).

## Bloqueos permanentes

Un bloqueo permanente nunca es automático. Es una acción del operador:

```php
$state = $shield->middleware();
$state->blockPermanently('203.0.113.5', 'manual decision after review');
```

o el formulario «bloquear permanentemente» del panel. Todo lo demás expira por sí solo.

## Escalada por intentos fallidos

Cuando `recordFailedAttempt()` lleva un contador a `max_failed_attempts` (25), la siguiente solicitud desde
esa dirección se bloquea una vez y el contador se limpia:

```php
// in your login handler, after a wrong password
$shield->middleware()->recordFailedAttempt($clientIp);
```

Esta es la única ruta que bloquea sin un hallazgo de detección; existe porque el credential stuffing
produce solicitudes HTTP perfectamente válidas.

## Elegir un modo para un despliegue

| Fase | Modo | Qué observar |
|---|---|---|
| 1. Observar | `monitor` | `php_shield_incidents`: qué reglas se disparan, en qué endpoints |
| 2. Ajustar | `monitor` | bajar puntuaciones de reglas ruidosas, desactivar reglas por endpoint, ampliar `trusted_ips` |
| 3. Aplicar | `block` | la tasa de 403/429, y si aparecen tickets de soporte |
| 4. Reputación | `block` | `ip_reputation` activado, primero con `block_score` alto, luego bajado |

Espere revisar los umbrales: una nueva característica que acepta entrada de usuario rica empezará a producir
hallazgos, y la bitácora lo dirá antes de que un usuario se queje.
