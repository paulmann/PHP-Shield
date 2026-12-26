# Zustand und Speicher
[English](06-State-and-Storage.md) · [Русский](06-State-and-Storage.ru.md) · **Deutsch** · [Español](06-State-and-Storage.es.md) · [中文](06-State-and-Storage.zh.md) · [हिन्दी](06-State-and-Storage.hi.md)

`Middleware\SecurityMiddleware` besitzt nur Zustand und sonst nichts: Sperren, das Vorfalljournal,
Zähler für Fehlversuche, Bereinigung und Statistiken. Sie prüft nie einen Payload — das ist Aufgabe der
Entscheidungsschicht (ADR-005).

Erreichen Sie es über das Shield:

```php
$state = $shield->middleware();
```

## Sperren

```php
$state->isIpBlocked('203.0.113.5');

$state->blockIp('203.0.113.5', 'scanner', $state::SEVERITY_HIGH);   // temporary, lifetime from severity
$state->blockPermanently('203.0.113.5', 'manual decision');          // operator only
$state->unblockIp('203.0.113.5');

$state->activeBlocks(50);      // the 50 newest active blocks, for a dashboard or a CLI report
```

Eine temporäre Sperre mit nicht positiver Dauer wird nie dauerhaft: `blockIp()` ignoriert sie, wenn
`block_duration` `0` ist, `AdminDashboard::blockIp()` wendet den Standard von 3600 s an, und
`MysqlBlockStore::block()` wendet denselben Standard von 3600 s für eine temporäre Sperre ohne nutzbare
Dauer an. Nur eine explizite `permanent`-Sperre erhält kein Ablaufdatum.

## Fehlversuche

```php
$state->recordFailedAttempt('203.0.113.5');   // call it from your login handler
$state->failedAttempts('203.0.113.5');
$state->clearFailedAttempts('203.0.113.5');   // after a successful login
```

Bei `max_failed_attempts` (25) wird die nächste Anfrage einmalig gesperrt und der Zähler zurückgesetzt.

## Vorfälle

```php
$state->recordIncident('203.0.113.5', 'login_bruteforce', 'Ten failed logins', 'high', ['endpoint' => '/login'], $userId);
$state->recentIncidentCount('203.0.113.5', 600);   // last 10 minutes
$state->recentIncidents(50);
```

Das Argument `context` wird vor der Speicherung mit `Support\PayloadRedactor` redigiert (sensible Schlüssel,
Objekte, Tiefe, Zeichenkettenlänge und Limits für Array-Elemente) und mit ersetztem ungültigem UTF-8 JSON-kodiert, sodass ein binärer Payload die Bedrohungsbehandlung nicht in eine fatale `JsonException` verwandeln kann (das war
ein Fehler in 1.x) und Anmeldedaten nicht ins Journal gelangen.

## Statistiken und Wartung

```php
$stats = $state->stats();   // totals by type and severity, top addresses, active block count
$state->cleanup(30);        // retention in days: expired blocks, old incidents, stale counters/admin failures
```

Planen Sie beide Bereinigungsarten ein: `cleanup()` für die Shield-Tabellen und
`DatabaseRateLimiter::prune()` für die Ratenlimit-Tabelle.

```sql
DELETE FROM php_shield_ip_blocks        WHERE block_type = 'temporary' AND expires_at <= NOW();
DELETE FROM php_shield_incidents        WHERE occurred_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
DELETE FROM php_shield_failed_attempts  WHERE last_attempt_at < DATE_SUB(NOW(), INTERVAL 1 DAY);
DELETE FROM php_shield_admin_login_attempts WHERE last_failure_at < DATE_SUB(NOW(), INTERVAL 1 DAY) AND (locked_until IS NULL OR locked_until < NOW());
DELETE FROM php_shield_rate_counters    WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
DELETE FROM php_shield_ip_reputation    WHERE expires_at <= NOW();
```

## Tabellen

| Tabelle | Inhalt |
|---|---|
| `php_shield_ip_blocks` | temporäre und dauerhafte Sperren, mit `severity`, `reason` und `expires_at` |
| `php_shield_incidents` | das Journal: Typ, Schweregrad, Beschreibung, JSON-Kontext, Adresse, Benutzer-ID |
| `php_shield_failed_attempts` | Zähler pro Adresse mit dem Zeitpunkt des letzten Versuchs |
| `php_shield_admin_login_attempts` | serverseitiger Admin-Anmeldefehlerzähler, letzter Fehler und `locked_until` mit Schlüssel `admin_login:<client IP>` |
| `php_shield_totp_counters` | höchster akzeptierter TOTP-Zeitschritt pro SHA-256 des Admin-Geheimnisses; macht Codes einmalig |
| `php_shield_reputation_queue` | Adressen, die auf eine AbuseIPDB-Abfrage warten (Async-Modus), mit Versuchen und `next_attempt_at` |
| `php_shield_rate_counters` | Sliding-Window-Buckets: eine Zeile pro Ratenlimit-Schlüssel und Fensterstart mit der Trefferzahl; der vorherige Bucket wird beim Lesen gewichtet |
| `php_shield_ip_reputation` | zwischengespeicherte Reputationsantworten mit ihrem Ablauf |

Das Schema ist `../migrations/schema.sql`. Tabellen werden beim ersten Gebrauch erstellt, solange `auto_migrate`
`true` ist; in der Produktion spielen Sie das Schema einmal ein und setzen `auto_migrate` auf `false` (oder verwenden
`../config/production.php`), damit kein DDL im Anforderungspfad läuft. Die 2.1-Tabelle
`php_shield_rate_limit` wird nicht mehr beschrieben und kann nach dem Upgrade gelöscht werden.

## Speicher-Schnittstellen

| Schnittstelle | Zweck |
|---|---|
| `Storage\BlockStoreInterface` | Sperren, Vorfälle, Statistiken — das Minimum, das ein Zustandsspeicher leisten muss |
| `Storage\FailedAttemptStoreInterface` | optional: Zähler und Eskalation |
| `Storage\MaintenanceStoreInterface` | optional: Aufbewahrungsbereinigung und Pruning |
| `Storage\AdminLoginStoreInterface` | optional: persistenter Admin-Fehlerzähler, Sperre und Bereinigung |
| `Storage\TotpReplayStoreInterface` | optional: atomarer Zähler des höchsten verwendeten TOTP-Schritts pro Geheimnis |

Ein minimaler eigener Store implementiert nur die erste und das Shield degradiert sauber: Zähler und
Bereinigung stehen einfach nicht mehr zur Verfügung. Der Admin-Pfad fällt auf die Sitzungssperre/den TOTP-Zähler zurück,
wenn die optionalen persistenten Schnittstellen fehlen; `MysqlBlockStore` implementiert alle.

```php
$shield = ShieldFactory::createWithComponents($blockStore, $rateLimiter, $config);
```

Ein eigener Store muss den Uhrvertrag einhalten: Ablaufzeiten in SQL vergleichen und berechnen
(`NOW()`, `DATE_ADD`, `DATE_SUB`), nie mit `date()` in PHP.
