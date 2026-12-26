# PHP Shield
[English](Home.md) · [Русский](Home.ru.md) · **Deutsch** · [Español](Home.es.md) · [中文](Home.zh.md) · [हिन्दी](Home.hi.md)

![PHP Shield](https://raw.githubusercontent.com/paulmann/PHP-Shield/main/assets/social-preview.png)

**Eine modulare Request-Firewall für PHP**: lokale Bedrohungserkennung, IPv4/IPv6-Reputation (AbuseIPDB.com
und AbuseIPDB.ru), Ratenbegrenzung, IP-Sperren mit schweregradabhängiger Dauer, ein Vorfalljournal und
ein Admin-Dashboard.

Ein einziger Einstiegspunkt, `Deynekin\PhpShield\Middleware\Shield::inspect()`, beantwortet eine einzige Frage:
**Darf diese Anfrage weiterlaufen, und wenn nicht, warum?**

## Was es ist

| Schicht | Klasse | Aufgabe |
|---|---|---|
| Entscheidung | `Middleware\Shield` | Ratenlimits, Prüfung von Payload und Headern, IP-Reputation, das Urteil |
| Zustand | `Middleware\SecurityMiddleware` | Sperren, Vorfalljournal, Zähler für Fehlversuche, Bereinigung, Statistiken |
| Erkennung | `Detection\*` | austauschbare Regeln, die einen Payload bewerten |
| Wissen | `ThreatIntel\*` | Reputation aus AbuseIPDB.com / AbuseIPDB.ru mit Cache und Circuit Breaker |

Zwei Richtlinien prägen jede Entscheidung:

- **Ein einzelner Fund sperrt nie jemanden.** Die Punkte summieren sich, und nur eine Summe über `block_threshold`
  blockiert. Über eine dauerhafte Sperre entscheidet ein Operator, nie ein regulärer Ausdruck.
- **Bei Infrastrukturproblemen wird nichts geschlossen (kein „fail closed").** Ein Ausfall von Datenbank, Redis
  oder API bedeutet „keine Daten", nicht „ablehnen".

## Wie über eine Anfrage entschieden wird

`inspect()` durchläuft die Schichten in fester Reihenfolge: billige Prüfungen zuerst, das Netzwerk zuletzt, und eine
vertrauenswürdige Adresse verlässt den Pfad, bevor Arbeit entsteht. Jeder Zweig endet im selben Entscheidungsarray,
sodass der Aufrufer dieselbe Struktur liest, ob die Anfrage erlaubt oder abgelehnt wurde.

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

Die Modus-Zweige stehen neben der Bewertung, nicht am Anfang: `monitor` und `challenge` ändern die Reaktion
auf einen Fund, nicht die Reihenfolge der Prüfungen. Die Reihenfolge selbst ist unter
[Erste Schritte](01-Getting-Started.de.md) aufgeführt.

## Was es nicht ist

Es ist kein Ersatz für Prepared Statements, Ausgabe-Escaping, CSP, Authentifizierung oder Session-Sicherheit.
Es verschafft Zeit und Sichtbarkeit; Fehler in der Anwendung behebt es nicht.

## Installation

```bash
composer require paulmann/php-shield
```

```php
$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';                 // start safe
$shield = ShieldFactory::create($config, new mysqli($host, $user, $pass, $db));

$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
```

## Wohin als Nächstes

| Wenn Sie … | Lesen Sie |
|---|---|
| es installieren und eine erste Entscheidung erhalten wollen | [Erste Schritte](01-Getting-Started.de.md) |
| wissen wollen, was jeder Konfigurationsschlüssel bewirkt | [Konfigurationsreferenz](02-Configuration.de.md) |
| die Erkennung verstehen oder abstimmen wollen | [Erkennungsregeln](03-Detection-Rules.de.md) |
| GeoIP-Ländersperrung, Passkeys, signierten Regel-Feed oder den Malware-Scanner nutzen wollen | [Zusätzliche Schutzmaßnahmen](16-Additional-Protections.de.md) |
| die AbuseIPDB-Reputation einschalten wollen | [IP-Reputation](04-IP-Reputation.de.md) |
| Modi und Sperrdauern verstehen wollen | [Modi und Sperrdauern](05-Modes-and-Blocks.de.md) |
| mit Sperren, Vorfällen und Zählern arbeiten wollen | [Zustand und Speicher](06-State-and-Storage.de.md) |
| einen Rate-Limiter wählen wollen | [Ratenbegrenzung](07-Rate-Limiting.de.md) |
| das Admin-Dashboard absichern wollen | [Admin-Dashboard](08-Admin-Dashboard.de.md) |
| hinter nginx, Cloudflare oder einem Balancer laufen wollen | [Reverse-Proxys und Client-IP](09-Reverse-Proxies.de.md) |
| in Produktion bereitstellen wollen | [Checkliste für den Produktivbetrieb](10-Production-Checklist.de.md) |
| etwas beheben wollen, das sich seltsam verhält | [Fehlerbehebung](11-Troubleshooting.de.md) |
| von SecurityMiddleware 1.x migrieren wollen | [Upgrade](12-Upgrading.de.md) |
| das Design verstehen wollen | [Architektur](13-Architecture.de.md) |
| wissen wollen, was das Security Review ergeben hat | [Sicherheit](14-Security.de.md) |
| Tests und Analyse ausführen wollen | [Entwicklung](15-Development.de.md) |

## Voraussetzungen

- PHP 8.5.14+, `ext-json`, `ext-mbstring`
- Optional: `ext-mysqli` (MySQL-Speicher und Dashboard), `ext-redis` (Redis-Ratenbegrenzer),
  `ext-curl` (Reputations- und Abfragen zu geleakten Passwörtern)

## Anderswo

- [Repository](https://github.com/paulmann/PHP-Shield) — README in sechs Sprachen:
  [English](https://github.com/paulmann/PHP-Shield/blob/main/README.md),
  [Русский](https://github.com/paulmann/PHP-Shield/blob/main/README.ru.md),
  [Deutsch](https://github.com/paulmann/PHP-Shield/blob/main/README.de.md),
  [Español](https://github.com/paulmann/PHP-Shield/blob/main/README.es.md),
  [中文](https://github.com/paulmann/PHP-Shield/blob/main/README.zh.md),
  [हिन्दी](https://github.com/paulmann/PHP-Shield/blob/main/README.hi.md)
- [Architecture decision records](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md)
- [Security review](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)
- [Schwachstelle melden](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)

## Lizenz

MIT.
