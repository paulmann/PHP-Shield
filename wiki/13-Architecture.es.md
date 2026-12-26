# Arquitectura
[English](13-Architecture.md) · [Русский](13-Architecture.ru.md) · [Deutsch](13-Architecture.de.md) · **Español** · [中文](13-Architecture.zh.md) · [हिन्दी](13-Architecture.hi.md)

## Cuatro capas, dos clases con una función cada una

```text
src/
├── ShieldFactory.php              ← wiring from configuration
├── Middleware/
│   ├── Shield.php                 ← decision: inspect() / isRequestAllowed()
│   └── SecurityMiddleware.php     ← state: blocks, incidents, counters, cleanup
├── Detection/                     ← rules + registry
├── ThreatIntel/                   ← AbuseIPDB.com / .ru, cache, circuit breaker
├── Ip/                            ← safe client IP resolution, CIDR, SSRF, FCrDNS
├── GeoIp/                         ← GeoIP country resolver
├── Scanner/                       ← read-only malware scanner
├── RateLimiting/                  ← database + Redis limiters
├── Storage/                       ← block store interfaces + MySQL
├── Admin/                         ← dashboard logic, sessions, CSRF
├── Support/                       ← typed config, redaction, headers
└── Exception/
```

| Capa | Clase | Posee | No debe |
|---|---|---|---|
| Decisión | `Middleware\Shield` | límites de tasa, análisis de payload y encabezados, reputación, el veredicto | escribir directamente en el almacenamiento |
| Estado | `Middleware\SecurityMiddleware` | bloqueos, diario de incidentes, contadores de intentos fallidos, limpieza, estadísticas | detectar nada |
| Detección | `Detection\*` | puntuar un valor, una regla por preocupación | saber del almacenamiento |
| Conocimiento | `ThreatIntel\*` | una respuesta de proveedor, la caché, el circuit breaker | bloquear una solicitud |

```mermaid
flowchart LR
    APP["Application code"] --> SH["Shield: the decision"]
    SH --> DET["Detection rules: 14 rules and the registry"]
    SH --> TI["ReputationChecker: providers, cache, quota, breaker"]
    SH --> RL["RateLimiter: database or Redis"]
    SH --> SM["SecurityMiddleware: the state"]
    SM --> BS["MysqlBlockStore"]
    SM --> STATS["incidents, counters, cleanup, statistics"]
    BS --> DB["php_shield_* tables"]
    RL --> DB
    TI --> DB
```

## Las decisiones detrás de esta estructura

| ADR | Decisión | Consecuencia |
|---|---|---|
| [001](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md) | cada categoría de detección es una clase que implementa `RuleInterface`, construida por `RuleFactory` | las reglas se prueban de forma aislada, los proyectos registran las suyas sin hacer fork |
| 002 | las puntuaciones se acumulan, solo un total por encima de `block_threshold` bloquea | ninguna expresión regular puede prohibir el acceso a un cliente para siempre; los bloqueos permanentes son una acción del operador |
| 003 | los encabezados reenviados se leen de derecha a izquierda, solo desde `trusted_proxies` | ninguna dirección elegida por el cliente, ninguna elusión silenciosa |
| 004 | `BlockStoreInterface` y `RateLimiterInterface` son los únicos contratos de almacenamiento | MySQL es una implementación; las pruebas no necesitan servicios |
| 005 | detección y estado son clases separadas | una única fuente de verdad cada una; la API de estado funciona desde un manejador de inicio de sesión o una CLI |
| 006 | los fallos de infraestructura fallan en abierto y se registran | una caída de base de datos o API no es una caída del sitio |
| 007 | un solo cliente para ambas comunidades de AbuseIPDB | `.com`, `.ru` o ambos, en un orden configurado, verificado por pruebas de contrato |
| 008 | caché, ventana de cuota y circuit breaker delante de `/check` | una ráfaga cuesta una consulta, un proveedor caído no cuesta nada |
| 009 | cada expiración se calcula en SQL | la biblioteca es agnóstica a la zona horaria; `date()` está prohibido en comparaciones almacenadas |

El texto completo, con alternativas y opciones rechazadas, está en
[docs/adr.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md).

## Flujo de la solicitud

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
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent"]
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

El orden es el diseño: comprobaciones baratas primero, red al final, y una dirección de confianza sale antes de hacer
ningún trabajo.

## Puntos de extensión

| Desea | Implemente | Conéctelo con |
|---|---|---|
| una regla de detección | `Detection\AbstractRule` | `RuleFactory::register()`, luego `enabled_rules` |
| un proveedor de reputación | `ThreatIntel\ReputationProviderInterface` | `ShieldFactory::buildProviders()` |
| un backend de almacenamiento | `Storage\BlockStoreInterface` (+ interfaces de capacidad opcionales) | `ShieldFactory::createWithComponents()` |
| un limitador de tasa | `RateLimiting\RateLimiterInterface` | `ShieldFactory::createWithComponents()` |
| una política de IP de cliente diferente | `Ip\IpResolver` | `createWithComponents(..., ipResolver: ...)` |
| un proveedor GeoIP | `GeoIp\CountryResolverInterface` | `Shield` / `createWithComponents(..., countryResolver: ...)` |

## Qué está deliberadamente ausente

- plugins, eventos y un contenedor: esta biblioteca se ejecuta dentro del camino de solicitud de otro y debe seguir
  siendo predecible;
- una cola o un worker en segundo plano: la limpieza es una llamada programada, no un demonio;
- un segundo motor de almacenamiento por el simple hecho de tenerlo: MySQL y Redis cubren las formas de despliegue que este proyecto
  apunta, y las interfaces dejan el resto a la aplicación.
