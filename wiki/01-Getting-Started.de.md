# Erste Schritte
[English](01-Getting-Started.md) · [Русский](01-Getting-Started.ru.md) · **Deutsch** · [Español](01-Getting-Started.es.md) · [中文](01-Getting-Started.zh.md) · [हिन्दी](01-Getting-Started.hi.md)

## Voraussetzungen

| Voraussetzung | Warum |
|---|---|
| PHP 8.5.14+ | erfordert PHP 8.5.14, die CI läuft mit PHP 8.5.14 |
| `ext-json` | Payload-Prüfung, Vorfallkontext, Dashboard-Antworten |
| `ext-mbstring` | multibyte-sichere Payload-Prüfung |
| `ext-mysqli` (optional) | MySQL-Block-Store, Datenbank-Ratenbegrenzer, Dashboard |
| `ext-redis` (optional) | Redis-Ratenbegrenzer für gleichzeitigen Datenverkehr |
| `ext-curl` (optional) | AbuseIPDB.com / AbuseIPDB.ru-Reputation und Have-I-Been-Pwned-Abfragen zu geleakten Passwörtern |

## Installation

```bash
composer require paulmann/php-shield
```

Kein MySQL? Stellen Sie das Shield aus Komponenten zusammen und liefern Sie Ihre eigenen `BlockStoreInterface` und
`RateLimiterInterface` — Erkennung, Header und Statistiken funktionieren weiterhin ohne Datenbank:

```php
$shield = ShieldFactory::createWithComponents($blockStore, $myRateLimiter, $config);
```

## Eine erste Anfrage

```php
<?php
require 'vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;

$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';              // journal everything, block nothing

$mysqli = new mysqli('127.0.0.1', 'user', 'pass', 'dbname');
$shield = ShieldFactory::create($config, $mysqli);

$decision = $shield->inspect(array_merge($_GET, $_POST), $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}

// Application logic continues...
```

Lassen Sie es einige Tage so laufen. Nichts wird gesperrt, alles Verdächtige landet in
`php_shield_incidents` mit dem Regelnamen, dem Score und dem Feld. Diese Tabelle ist die Grundlage für Ihre
Abstimmung.

## Das Entscheidungsarray

| Schlüssel | Typ | Bedeutung |
|---|---|---|
| `blocked` | bool | darf die Anfrage weiterlaufen |
| `status` | int | zu sendender HTTP-Status (403, 429 oder 200) |
| `reason` | string | maschinenlesbarer Code, siehe unten |
| `detail` | string | menschenlesbare Erklärung, sicher zum Protokollieren |
| `score` | int | kumulierte Punktzahl der Funde |
| `findings` | string[] | Regelnamen oder `ip_reputation:<provider>` |

Gründe: `ip_blocked`, `too_many_failures`, `rate_limited`, `ip_reputation`, `threat_detected`,
`challenge_required`, `suspicious_user_agent`, `spoofed_crawler`, `country_blocked`.

`isRequestAllowed()` liefert dieselbe Entscheidung, reduziert auf einen booleschen Wert.

## Reihenfolge der Prüfungen

Die Reihenfolge ist fest und beabsichtigt — eine billige Prüfung läuft nie nach einer teuren:

1. Hauptschalter `enabled` → erlauben;
2. vertrauenswürdige Adresse → erlauben, nie gesperrt, nie gezählt;
3. aktive Sperre → ablehnen 403 `ip_blocked`;
4. GeoIP-Länderrichtlinie (falls aktiviert) → ablehnen 403 `country_blocked` oder Challenge;
5. Crawler-Prüfung (falls aktiviert) → ablehnen 403 `spoofed_crawler` oder Challenge;
6. Zähler für Fehlversuche über `max_failed_attempts` → einmalig sperren, ablehnen 403;
7. Ratenlimits → ablehnen 429 `rate_limited` (im `monitor` protokolliert);
8. IP-Reputation → sperren, protokollieren oder ignorieren;
9. `whitelisted_paths` (strenge kanonische Pfade) → Schritte 10–11 überspringen;
10. Payload-Prüfung (GET, POST, `REQUEST_URI`) → bewerten, protokollieren, sperren, erlauben;
11. Header-Prüfung (User-Agent) → protokollieren oder sperren;
12. erlauben.

## Wohin der Zustand geht

Mit MySQL werden die Tabellen beim ersten Gebrauch erstellt (`auto_migrate`). Setzen Sie in der Produktion einmalig
`../migrations/schema.sql` ein und setzen Sie `auto_migrate` auf `false`, damit kein DDL im Anforderungspfad läuft.
Tabellenliste und Wartungs-SQL: [Zustand und Speicher](06-State-and-Storage.de.md).

## Nächste Schritte

1. Lesen Sie die [Konfigurationsreferenz](02-Configuration.de.md) und setzen Sie `trusted_ips` und `trusted_proxies`.
2. Stimmen Sie mit den [Erkennungsregeln](03-Detection-Rules.de.md) ab.
3. Reputation hinzufügen: [IP-Reputation](04-IP-Reputation.de.md).
4. Den Modus gezielt wechseln: [Modi und Sperrdauern](05-Modes-and-Blocks.de.md).
5. Vor dem Produktivbetrieb: [Checkliste für den Produktivbetrieb](10-Production-Checklist.de.md).
