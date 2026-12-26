# Solución de problemas
[English](11-Troubleshooting.md) · [Русский](11-Troubleshooting.ru.md) · [Deutsch](11-Troubleshooting.de.md) · **Español** · [中文](11-Troubleshooting.zh.md) · [हिन्दी](11-Troubleshooting.hi.md)

Empiece por el array de decisión. Nombra la capa que rechazó la solicitud, así que la mayoría de las
filas de abajo se leen de `reason` y `findings`.

| Síntoma | Causa | Solución |
|---|---|---|
| Todo se permite | `mode = monitor` | cambie a `block` tras el ajuste |
| `ConfigurationException: Unknown mode` | error tipográfico como `blocks` | use `monitor`, `challenge` o `block` |
| `ConfigurationException` sobre un nombre de regla | `enabled_rules` incluye una regla que no está registrada | elimine el nombre o registre la regla primero |
| Los bloqueos desaparecen de inmediato | los relojes de PHP y MySQL difieren | ya está gestionado: las expiraciones usan el reloj de la base de datos; compruebe `auto_migrate` y que el esquema coincida |
| `403` para un cliente legítimo detrás de un proxy | `trusted_proxies` está vacío, así que la dirección del proxy se usa como cliente | añada la red del proxy, véase [Proxies inversos](09-Reverse-Proxies.es.md) |
| Un cliente elude todo | un `X-Forwarded-For` falsificado coincide con una entrada de `trusted_ips` | mantenga `trusted_ips` estrecho; verifique con `curl -H 'X-Forwarded-For: 127.0.0.1'` |
| La reputación nunca bloquea | desactivada, sin clave, puntuación por debajo de `block_score` o modo `monitor` | lea [Reputación de IP](04-IP-Reputation.es.md) — la lista de verificación de allí está ordenada |
| La reputación deja de funcionar tras una caída | el circuit breaker está abierto | espere `circuit_breaker.cooldown` segundos |
| El límite de tasa nunca se activa | `rate_limiter = database` y falta la tabla | aplique `../migrations/schema.sql` o active `auto_migrate` |
| Las ráfagas legítimas reciben `429` | dirección compartida/NAT, o el límite por minuto es inferior a las subconsultas de la propia página | aumente `minute.limit` o excluya rutas estáticas |
| Las tablas antiguas carecen de `severity` | actualización desde 1.x | `auto_migrate` añade la columna o ejecute el `ALTER` de `schema.sql` |
| Error fatal `fetch_assoc() on bool` | corregido en 2.0.0 (F-05) | actualice |
| `JsonException` al manejar una amenaza | corregido en 2.0.0 (F-04): el UTF-8 inválido se sustituye | actualice |
| El inicio de sesión del panel no hace nada | `admin.password_hash` está vacío — eso desactiva el inicio de sesión por diseño | genere un hash y establézcalo |
| El panel muestra la configuración equivocada | se despliega un archivo de configuración distinto | `inspect()` y el panel deben usar el mismo array |

## «Bloqueó una solicitud legítima»

1. Busque el incidente: regla, puntuación, campo, endpoint, dirección.
2. Reproduzca en modo `monitor` con el mismo payload.
3. Decida: baje la puntuación de la regla, desactive la regla para ese endpoint o ponga la dirección en la lista blanca.
4. No aumente `block_threshold` para arreglar un endpoint — oculta ataques reales en todas partes.
5. Compruebe la vía de desbloqueo: la dirección permanece bloqueada durante la duración de su severidad, así que desbloquéela
   explícitamente con `unblockIp()` o el panel.

## «No se bloquea nada en modo `block`»

| Comprobación | Cómo |
|---|---|
| ¿Se llama realmente al shield? | registre `$decision['reason']` para una solicitud que debería activar una regla |
| ¿La dirección es de confianza? | devolvería `allowed` antes de cualquier análisis; mire `trusted_ips` y la IP de cliente resuelta |
| ¿La puntuación supera el umbral? | un acierto de regla suele ser 30–50; un solo hallazgo no debería bloquear por diseño |
| ¿Está activada la regla? | `enabled_rules` y `rules.<name>.enabled` |
| ¿Se analiza el payload en absoluto? | `enable_content_scanning`, `scan_request_uri` y los nombres de campo que pasa |

## «Va lento»

La reputación es la única capa que habla con la red: tiempo de espera de 2 s por defecto, una caché
compartida, un circuit breaker y una ventana de cuota delante. Si el camino de la solicitud va lento,
compruebe en este orden:

1. `cache_ttl` — un TTL corto significa una consulta por solicitud;
2. latencia y tiempos de espera del proveedor en el diario;
3. el limitador de base de datos bajo concurrencia — pase a Redis;
4. `auto_migrate` accidentalmente en `true` en producción (DDL en cada solicitud, F-06).

## Diagnosticar sin panel

```php
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
error_log(json_encode($decision));

$stats = $shield->middleware()->stats();
$recent = $shield->middleware()->recentIncidents(20);
```

## Sigue atascado

Abra una incidencia con el array de decisión, la configuración mínima y las versiones de
PHP/extensiones — véase
[SUPPORT.md](https://github.com/paulmann/PHP-Shield/blob/main/SUPPORT.md). Para una vulnerabilidad, use la
vía privada de
[SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md), nunca una incidencia pública.
