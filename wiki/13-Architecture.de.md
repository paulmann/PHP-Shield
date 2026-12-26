# Architektur
[English](13-Architecture.md) · [Русский](13-Architecture.ru.md) · **Deutsch** · [Español](13-Architecture.es.md) · [中文](13-Architecture.zh.md) · [हिन्दी](13-Architecture.hi.md)

## Vier Schichten, zwei Klassen mit je einer Aufgabe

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

| Schicht | Klasse | Verantwortlich für | Darf nicht |
|---|---|---|---|
| Entscheidung | `Middleware\Shield` | Ratenlimits, Payload- und Header-Prüfung, Reputation, das Urteil | direkt in den Speicher schreiben |
| Zustand | `Middleware\SecurityMiddleware` | Sperren, Vorfalljournal, Zähler für Fehlversuche, Bereinigung, Statistiken | irgendetwas erkennen |
| Erkennung | `Detection\*` | Bewertung eines Werts, eine Regel pro Anliegen | Speicher kennen |
| Wissen | `ThreatIntel\*` | eine Provider-Antwort, der Cache, der Breaker | eine Anfrage blockieren |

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

## Die Entscheidungen hinter der Form

| ADR | Entscheidung | Konsequenz |
|---|---|---|
| [001](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md) | jede Erkennungskategorie ist eine Klasse, die `RuleInterface` implementiert und von `RuleFactory` gebaut wird | Regeln sind isoliert testbar, Projekte registrieren ihre eigenen ohne Fork |
| 002 | Scores summieren sich, nur eine Summe über `block_threshold` blockiert | kein regulärer Ausdruck kann einen Kunden für immer sperren; dauerhafte Sperren sind eine Operator-Aktion |
| 003 | Forwarded-Header werden von rechts nach links gelesen, nur von `trusted_proxies` | keine vom Client gewählte Adresse, keine stille Umgehung |
| 004 | `BlockStoreInterface` und `RateLimiterInterface` sind die einzigen Speicherverträge | MySQL ist eine Implementierung; Tests brauchen keine Dienste |
| 005 | Erkennung und Zustand sind getrennte Klassen | je eine Quelle der Wahrheit; die State-API funktioniert aus einem Login-Handler oder einem CLI |
| 006 | Infrastrukturfehler scheitern offen und werden protokolliert | ein Datenbank- oder API-Ausfall ist kein Seitenausfall |
| 007 | ein Client für beide AbuseIPDB-Communities | `.com`, `.ru` oder beide, in konfigurierter Reihenfolge, durch Vertragstests verifiziert |
| 008 | Cache, Kontingentfenster und Circuit Breaker stehen vor `/check` | ein Schwall kostet eine Abfrage, ein fehlerhafter Provider kostet nichts |
| 009 | jeder Ablauf wird in SQL berechnet | die Bibliothek ist zeitzonenagnostisch; `date()` ist in gespeicherten Vergleichen verboten |

Der vollständige Text mit Alternativen und verworfenen Optionen steht in
[docs/adr.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md).

## Anforderungsfluss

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

Die Reihenfolge ist das Design: billige Prüfungen zuerst, Netzwerk zuletzt, und eine vertrauenswürdige Adresse beendet den Pfad, bevor
Arbeit entsteht.

## Erweiterungspunkte

| Sie möchten | Implementieren | Einbinden mit |
|---|---|---|
| eine Erkennungsregel | `Detection\AbstractRule` | `RuleFactory::register()`, dann `enabled_rules` |
| einen Reputationsprovider | `ThreatIntel\ReputationProviderInterface` | `ShieldFactory::buildProviders()` |
| ein Speicher-Backend | `Storage\BlockStoreInterface` (+ optionale Fähigkeits-Schnittstellen) | `ShieldFactory::createWithComponents()` |
| einen Rate-Limiter | `RateLimiting\RateLimiterInterface` | `ShieldFactory::createWithComponents()` |
| eine andere Client-IP-Richtlinie | `Ip\IpResolver` | `createWithComponents(..., ipResolver: ...)` |
| einen GeoIP-Provider | `GeoIp\CountryResolverInterface` | `Shield` / `createWithComponents(..., countryResolver: ...)` |

## Was absichtlich fehlt

- Plugins, Events und ein Container: Diese Bibliothek läuft im Anforderungspfad von jemand anderem und muss
  vorhersehbar bleiben;
- eine Warteschlange oder ein Hintergrund-Worker: Bereinigung ist ein geplanter Aufruf, kein Daemon;
- eine zweite Speicher-Engine um ihrer selbst willen: MySQL und Redis decken die Deployment-Formen ab, die dieses Projekt
  anvisiert, und die Schnittstellen überlassen den Rest der Anwendung.
