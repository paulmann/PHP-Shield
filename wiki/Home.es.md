# PHP Shield
[English](Home.md) · [Русский](Home.ru.md) · [Deutsch](Home.de.md) · **Español** · [中文](Home.zh.md) · [हिन्दी](Home.hi.md)

![PHP Shield](https://raw.githubusercontent.com/paulmann/PHP-Shield/main/assets/social-preview.png)

**Un firewall modular de solicitudes para PHP**: detección local de amenazas, reputación de IPv4/IPv6 (AbuseIPDB.com
y AbuseIPDB.ru), limitación de tasa, bloqueo de IP con duraciones según la severidad, una bitácora de incidentes y
un panel de administración.

Un único punto de entrada, `Deynekin\PhpShield\Middleware\Shield::inspect()`, responde a una sola pregunta: **¿puede
continuar esta solicitud y, si no, por qué?**

## Qué es

| Capa | Clase | Responsabilidad |
|---|---|---|
| Decisión | `Middleware\Shield` | límites de tasa, escaneo de payload y encabezados, reputación de IP, el veredicto |
| Estado | `Middleware\SecurityMiddleware` | bloqueos, bitácora de incidentes, contadores de intentos fallidos, limpieza, estadísticas |
| Detección | `Detection\*` | reglas conectables que puntúan un payload |
| Conocimiento | `ThreatIntel\*` | reputación de AbuseIPDB.com / AbuseIPDB.ru con caché y cortacircuitos |

Dos reglas de política condicionan cada decisión:

- **Un solo hallazgo nunca bloquea a nadie.** Las puntuaciones se acumulan y solo un total superior a `block_threshold`
  bloquea. Un bloqueo permanente es una decisión del operador, nunca una expresión regular.
- **Nada falla cerrado ante problemas de infraestructura.** Una caída de la base de datos, de Redis o de la API significa «sin
  datos», no «denegar».

## Cómo se decide una solicitud

`inspect()` recorre las capas en un orden fijo: primero las comprobaciones baratas, la red al final, y una dirección de confianza
sale del camino antes de realizar ningún trabajo. Toda rama termina en el mismo array de decisión, de modo que quien llama
lee una misma forma tanto si la solicitud se permitió como si se rechazó.

```mermaid
flowchart TD
    REQ(["HTTP request"]) --> INSPECT["Shield::inspect()"]
    INSPECT --> ENABLED{"enabled?"}
    ENABLED -->|no| ALLOW(["allow"])
    ENABLED -->|yes| TRUSTED{"client IP in trusted_ips?"}
    TRUSTED -->|yes, never counted| ALLOW
    TRUSTED -->|no| BLOCKED{"address blocked?"}
    BLOCKED -->|yes| DENY403["403 ip_blocked"]
    BLOCKED -->|no| FAILS{"failed attempts at limit?"}
    FAILS -->|yes| BLOCK1["block once"]
    BLOCK1 --> DENY403B["403 too_many_failures"]
    FAILS -->|no| RATE{"rate limit exceeded?"}
    RATE -->|yes| BLOCK2["block 300 s"]
    BLOCK2 --> DENY429["429 rate_limited"]
    RATE -->|no| REPUTATION["IP reputation: cache, provider fallback, breaker"]
    REPUTATION --> SCORED{"abuse score"}
    SCORED -->|block_score and above| BLOCK3["block + incident"]
    BLOCK3 --> DENY403C["403 ip_reputation"]
    SCORED -->|flag_score and above| JOURNAL1["journal only"]
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI, raw body/JSON, headers"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent + scan_headers"]
    FINDING -->|clean| HEADERS
    HEADERS -->|scanner| JOURNAL3["journal or block"]
    HEADERS -->|clean| ALLOW
    JOURNAL3 --> ALLOW
    ALLOW --> DECISION["decision array: blocked, status, reason, detail, score, findings"]
    DENY403 --> DECISION
    DENY403B --> DECISION
    DENY429 --> DECISION
    DENY403C --> DECISION
    DENY403D --> DECISION
    DENY403E --> DECISION
    DECISION --> APP(["application or error response"])
    classDef allow fill:#d3f9d8,stroke:#2f9e44,color:#000000
    classDef deny fill:#ffe3e3,stroke:#c92a2a,color:#000000
    classDef step fill:#e7f5ff,stroke:#1c7ed6,color:#000000
    class ALLOW,APP allow
    class DENY403,DENY403B,DENY429,DENY403C,DENY403D,DENY403E deny
    class INSPECT,SCAN,DECISION step
```

Las ramas de modo están junto a la puntuación, no al principio: `monitor` y `challenge` cambian la reacción
ante un hallazgo, no el orden de las comprobaciones. El orden en sí se detalla en
[Primeros pasos](01-Getting-Started.es.md).

## Qué no es

No es un sustituto de las consultas preparadas, el escape de salida, la CSP, la autenticación o la seguridad
de sesiones. Gana tiempo y visibilidad; no corrige los defectos de la aplicación.

## Instalación

```bash
composer require paulmann/php-shield
```

```php
$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';                 // start safe
$shield = ShieldFactory::create($config, new mysqli($host, $user, $pass, $db));

$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
```

## Adónde ir después

| Si desea… | Lea |
|---|---|
| instalarlo y obtener una primera decisión | [Primeros pasos](01-Getting-Started.es.md) |
| saber qué hace cada clave de configuración | [Referencia de configuración](02-Configuration.es.md) |
| entender o ajustar la detección | [Reglas de detección](03-Detection-Rules.es.md) |
| usar el bloqueo de países por GeoIP, passkeys, el feed de reglas firmado o el escáner de malware | [Protecciones adicionales](16-Additional-Protections.es.md) |
| activar la reputación de AbuseIPDB | [Reputación de IP](04-IP-Reputation.es.md) |
| entender los modos y las duraciones de los bloqueos | [Modos y duración de los bloqueos](05-Modes-and-Blocks.es.md) |
| trabajar con bloqueos, incidentes y contadores | [Estado y almacenamiento](06-State-and-Storage.es.md) |
| elegir un limitador de tasa | [Limitación de tasa](07-Rate-Limiting.es.md) |
| proteger el panel de administración | [Panel de administración](08-Admin-Dashboard.es.md) |
| ejecutarse detrás de nginx, Cloudflare o un balanceador | [Proxies inversos e IP del cliente](09-Reverse-Proxies.es.md) |
| desplegar en producción | [Lista de verificación para producción](10-Production-Checklist.es.md) |
| corregir algo que se comporta de forma extraña | [Solución de problemas](11-Troubleshooting.es.md) |
| migrar desde SecurityMiddleware 1.x | [Actualización](12-Upgrading.es.md) |
| entender el diseño | [Arquitectura](13-Architecture.es.md) |
| saber qué encontró la revisión de seguridad | [Seguridad](14-Security.es.md) |
| ejecutar las pruebas y el análisis | [Desarrollo](15-Development.es.md) |

## Requisitos

- PHP 8.5.14+, `ext-json`, `ext-mbstring`
- Opcional: `ext-mysqli` (almacenamiento MySQL y panel), `ext-redis` (limitador de tasa Redis),
  `ext-curl` (reputación y comprobación de contraseñas filtradas)

## En otros lugares

- [Repositorio](https://github.com/paulmann/PHP-Shield) — README en seis idiomas:
  [English](https://github.com/paulmann/PHP-Shield/blob/main/README.md),
  [Русский](https://github.com/paulmann/PHP-Shield/blob/main/README.ru.md),
  [Deutsch](https://github.com/paulmann/PHP-Shield/blob/main/README.de.md),
  [Español](https://github.com/paulmann/PHP-Shield/blob/main/README.es.md),
  [中文](https://github.com/paulmann/PHP-Shield/blob/main/README.zh.md),
  [हिन्दी](https://github.com/paulmann/PHP-Shield/blob/main/README.hi.md)
- [Registros de decisiones de arquitectura](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md)
- [Revisión de seguridad](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)
- [Informar de una vulnerabilidad](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)

## Licencia

MIT.
