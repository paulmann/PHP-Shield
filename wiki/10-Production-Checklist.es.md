# Lista de verificación para producción
[English](10-Production-Checklist.md) · [Русский](10-Production-Checklist.ru.md) · [Deutsch](10-Production-Checklist.de.md) · **Español** · [中文](10-Production-Checklist.zh.md) · [हिन्दी](10-Production-Checklist.hi.md)

Una lista de verificación de despliegue, en el orden que evita sorpresas. Cada punto es algo que ha
salido mal en un despliegue real de este patrón.

## 1. Observe antes de aplicar

- [ ] `mode = monitor`
- [ ] `auto_migrate = true` para la primera ejecución (o aplique `../migrations/schema.sql` usted mismo; `../config/production.php` lo establece en `false`)
- [ ] el panel muestra estadísticas en vivo
- [ ] `php_shield_incidents` se va llenando con tipo, severidad, endpoint y campo

## 2. Ajuste según su propio tráfico

- [ ] lea una semana de incidentes; desactive las reglas que solo se activan con sus propios editores de contenido
- [ ] establezca `trusted_ips` en sus propias redes y monitorización, nada más amplio
- [ ] establezca `trusted_proxies` exactamente en los proxies delante de PHP
- [ ] verifique la dirección del cliente con un `X-Forwarded-For` falsificado (véase
      [Proxies inversos](09-Reverse-Proxies.es.md))

## 3. Refuerce el almacenamiento

- [ ] `auto_migrate = false` — sin DDL en el camino de la solicitud (`config/production.php` lo establece)
- [ ] `migrations/schema.sql` aplicado (incluidas `php_shield_admin_login_attempts`, `php_shield_totp_counters` y `php_shield_rate_counters`), deriva del esquema comprobada (`tools/db-selftest.php`)
- [ ] si actualiza desde 2.2.0: revise la nota V-11 sobre IPv6 con asignación IPv4 en `migrations/schema.sql`
- [ ] el usuario de base de datos del shield no tiene privilegios `DROP`, `GRANT` ni `FILE`
- [ ] `DatabaseRateLimiter::prune()` y `cleanup()` están programados
- [ ] `tools/reputation-worker.php` se ejecuta desde cron cada minuto cuando `ip_reputation.enabled` es true
  (modo async); `--status` muestra el tamaño de la cola. Defina explícitamente `DB_HOST`, `DB_USER`, `DB_PASS` y
  `DB_NAME` no vacíos — el worker no tiene respaldo localhost/root/contraseña vacía
- [ ] La cola de reputación está drenada: `SELECT COUNT(*) FROM php_shield_reputation_queue` se mantiene pequeño;
  `ip_reputation.max_queue` lo limita si el worker se detiene

## 4. Concurrencia

- [ ] `rate_limiter = redis` si más de un worker PHP puede aceptar solicitudes
- [ ] Redis no es accesible desde internet
- [ ] se probó una caída de Redis: las solicitudes deben seguir pasando (falla en abierto) y registrarse

## 5. Reputación

- [ ] `ip_reputation.enabled = true` con `block_score` alto (por ejemplo 90) durante los primeros días
- [ ] las claves viven en el entorno (`ABUSEIPDB_API_KEY`, `ABUSEIPDB_RU_API_KEY`), nunca en el árbol
- [ ] `tools/live-abuseipdb.php` responde una vez y se entiende la ventana de cuota
- [ ] el segundo proveedor está configurado como respaldo

## 6. Panel

- [ ] `admin.password_hash` establecido desde el entorno; un hash vacío desactiva el inicio de sesión
- [ ] `DB_HOST`, `DB_USER`, `DB_PASS` y `DB_NAME` establecidos en el entorno — el panel se niega a iniciarse en caso contrario
- [ ] solo HTTPS, `cookie_secure` resuelto desde `$_SERVER['HTTPS']` (o establecido en `true` por `config/production.php`)
- [ ] `admin.allowed_ips` completado (el panel advierte mientras esté vacío)
- [ ] `admin.totp_secret` configurado si el panel es accesible desde fuera de una red de confianza; debe ser base32 válido que decodifique al menos 16 bytes (los secretos inválidos fallan al arrancar), y los códigos aceptados son de un solo uso
- [ ] una configuración externa personalizada se permite explícitamente mediante `PHP_SHIELD_CONFIG_DIR` (`PHP_SHIELD_CONFIG` debe permanecer dentro del proyecto o de ese directorio)
- [ ] verifique el comportamiento fail-closed del limitador/bloqueo de inicio de sesión de admin (503 cuando el estado no está disponible) y mantenga el camino del visitante fail-open
- [ ] opcionalmente configure `geoip` (CSV local CIDR,ISO), `rule_feed` (clave Ed25519 + cron de `tools/rules-feed.php` + `cache_file`) y un análisis de malware de solo lectura (`tools/malware-scan.php`)
- [ ] mantenga `admin.reject_breached_passwords` desactivado a menos que se permita HTTPS saliente a `api.pwnedpasswords.com`; falla en abierto ante errores
- [ ] si usa `Support\WebAuthn` para passkeys, almacene credenciales solo tras acciones de admin autenticadas, valide el origen/RP ID y persista el contador de firmas
- [ ] ruta restringida a nivel del servidor web (lista blanca, VPN o autenticación HTTP)
- [ ] ningún secreto en el archivo de configuración del panel (`/public/admin/config.php` está ignorado por git)
- [ ] revise el registro de auditoría de admin (incidentes `admin_*`) tras el primer inicio de sesión

## 7. Encabezados y respuesta

- [ ] `SecurityHeaders::send()` llamado al principio de la solicitud
- [ ] el cuerpo de respuesta 403/429 es JSON o HTML según esperan sus clientes — `inspect()` le da el
      estado, el motivo y una cadena de detalle

## 8. Aplique, luego vigile

- [ ] cambie a `mode = block`
- [ ] vigile la tasa de 403/429 durante un día; un pico inesperado es un falso positivo, no una victoria
- [ ] añada la monitorización a sus alertas: tasa de incidentes, número de bloqueos, errores del proveedor de reputación
- [ ] documente la reversión: una clave de configuración de vuelta a `monitor`

## Reversión

```php
$config['mode'] = 'monitor';   // stop blocking immediately, keep observing
```

Nada más cambia: los bloqueos ya emitidos permanecen hasta que expiran, y `unblockIp()` los elimina si
también lo necesita. No hay ninguna migración que deshacer.
