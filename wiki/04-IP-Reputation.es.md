# Reputación de IP: AbuseIPDB.com y AbuseIPDB.ru
[English](04-IP-Reputation.md) · [Русский](04-IP-Reputation.ru.md) · [Deutsch](04-IP-Reputation.de.md) · **Español** · [中文](04-IP-Reputation.zh.md) · [हिन्दी](04-IP-Reputation.hi.md)

Ambos servicios hablan el mismo contrato de API v2 — `/check`, el encabezado `Key:`, los mismos sobres — así que
la biblioteca incluye un solo cliente, `ThreatIntel\AbuseIpDbProvider`, parametrizado por URL base, y
`ReputationChecker` prueba los proveedores configurados en orden.

## Asíncrono por defecto

La capa de reputación nunca está en la ruta de la solicitud. `Shield::inspect()` lee la caché y, ante un
fallo de caché, escribe una fila en `php_shield_reputation_queue`; la respuesta la obtiene un worker que se ejecuta
desde cron. Cambie a `'mode' => 'sync'` solo para endpoints de bajo tráfico, pruebas y herramientas CLI.

| Modo | Ruta de la solicitud | Cuándo se aplica el veredicto |
|---|---|---|
| `async` (predeterminado) | lectura de caché + como máximo un `INSERT` | a partir de la siguiente solicitud después de que el worker almacenara la respuesta |
| `sync` | una llamada HTTP acotada por `timeout` | de inmediato |

```bash
# every minute
* * * * * php /path/to/PHP-Shield/tools/reputation-worker.php >> /var/log/php-shield-reputation.log 2>&1

php tools/reputation-worker.php --status       # queue size, providers, mode
php tools/reputation-worker.php --ip=8.8.8.8   # one address now (debugging)
```

El worker imprime una línea, adecuada para un log:

```
processed=2 fetched=2 empty=0 failed=0 skipped=0 queued=0
```

Consecuencias que conviene conocer:

- la primera visita de una dirección nueva nunca se retrasa y nunca se bloquea *a causa de* AbuseIPDB: la
  puntuación se confirma o se descarta en una solicitud posterior;
- `per_run` limita las llamadas por ejecución del worker, así que la cuota diaria se gasta gradualmente;
- una consulta fallida permanece en la cola con retroceso `retry_after` en lugar de descartarse;
- si el worker no se ejecuta, nada se rompe: el shield sigue funcionando con las reglas locales y la
  cola crece hasta `max_queue` (10 000 por defecto); las direcciones adicionales se descartan en lugar de
  crecer sin límite.

## Configuración

```php
$config['ip_reputation'] = [
    'enabled' => true,
    'mode' => 'async', // async (default) | sync
    'block_score' => 75,
    'flag_score' => 25,
    'cache_ttl' => 86400,
    'max_age_days' => 90,
    'timeout' => 2,        // sync mode only
    'queue_batch' => 50,   // addresses claimed per worker run
    'per_run' => 100,      // lookups per worker run (quota guard)
    'max_queue' => 10000,  // hard cap on the waiting queue; 0 = unlimited
    'retry_after' => 300,  // retry delay after a failed lookup
    'circuit_breaker' => ['failures' => 5, 'cooldown' => 120],
    'providers' => [
        ['name' => 'abuseipdb.com', 'base_url' => 'https://api.abuseipdb.com/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_API_KEY'],
        ['name' => 'abuseipdb.ru',  'base_url' => 'https://abuseipdb.ru/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_RU_API_KEY'],
    ],
];
```

`api_key` permanece como `null`; la clave se lee de la variable de entorno nombrada por `api_key_env`. Nunca
confirme una clave en el repositorio y nunca ponga una en el archivo de configuración del panel.

## Cómo una puntuación se convierte en decisión

| `abuseConfidenceScore` | Resultado |
|---|---|
| `>= block_score` y no en lista blanca | incidente + bloqueo (severidad `high`, `critical` a partir de 90) + `403 ip_reputation` |
| `>= flag_score` | un incidente `ip_reputation_flag` cada 10 minutos, solicitud permitida |
| por debajo de `flag_score` | ignorado |
| `isWhitelisted = true` | siempre ignorado |

En modo `monitor` una puntuación alta se registra y la solicitud sigue pasando.

## Garantías operativas

- **Primero la caché.** Un acierto no cuesta red y se comparte mediante `php_shield_ip_reputation`.
- **La ruta de la solicitud nunca llama a la API** en modo `async`: encola la dirección y continúa.
- **Retroceso ante fallo.** Una consulta que no pudo responderse permanece en cola con `retry_after`
  segundos, así que una caída no puede hacer girar el worker ni quemar la cuota.
- **Las direcciones privadas nunca se consultan.** Los rangos de bucle invertido (loopback), RFC 1918, CGNAT y link-local se
  omiten: una dirección local no tiene reputación pública.
- **Respaldo entre proveedores.** Un proveedor que falla pasa la pregunta al siguiente; la respuesta registra
  qué proveedor la produjo en `findings` como `ip_reputation:<provider>`.
- **Disciplina de cuota.** Un `429` abre una ventana tomada de `Retry-After` o `X-RateLimit-Reset`, y
  nada se reintenta dentro del proceso: cada consulta siguiente espera en lugar de quemar la cuota restante.
- **Cortacircuitos.** Tras `circuit_breaker.failures` errores consecutivos, un proveedor se omite durante
  `cooldown` segundos y luego se vuelve a intentar.
- **Límite de cola.** `max_queue` acota la cola de espera, así que las direcciones de origen rotativas no pueden hacer crecer la
  tabla sin límite entre ejecuciones del worker.
- **Falla en abierto.** Un tiempo de espera agotado, un 5xx o una clave rechazada nunca bloquean a un visitante: el shield continúa con
  las reglas locales y registra la caída.

## Probar la integración

```bash
export ABUSEIPDB_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8

export ABUSEIPDB_RU_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/live-abuseipdb.php` imprime la respuesta sin procesar, el `IpReputation` analizado y si los umbrales configurados
bloquearían. Realiza exactamente una solicitud: la cuota no es gratuita.

## Cuando la reputación «no bloquea»

Recorra esta lista en orden: cada elemento se ha visto en producción:

1. `ip_reputation.enabled` está en `false`;
2. `mode` es `monitor` (la reputación se registra, nunca se bloquea);
3. falta la clave, está vacía o fue rechazada: la bitácora muestra un error del proveedor;
4. la puntuación está por debajo de `block_score`: `flag_score` solo registra;
5. la dirección está en la lista blanca del proveedor (`isWhitelisted = true`);
6. el cortacircuitos está abierto tras una caída: espere `cooldown`;
7. la dirección es privada o reservada, así que nunca se consultó.

## Control de costes

| Ajuste | Efecto |
|---|---|
| `cache_ttl` | 86 400 s significa una consulta por dirección por día |
| `block_score` / `flag_score` | un `flag_score` más alto significa menos entradas en la bitácora, el mismo número de consultas |
| `max_age_days` | ventanas más grandes devuelven más historial, no más solicitudes |
| `timeout` | 2 s es suficiente; un tiempo de espera más largo solo ralentiza la ruta de la solicitud cuando el proveedor está caído |

Las cuotas de AbuseIPDB son por cuenta; una caché por dirección es la única protección real, y está activada
por defecto.
