# Upgrade
[English](12-Upgrading.md) · [Русский](12-Upgrading.ru.md) · **Deutsch** · [Español](12-Upgrading.es.md) · [中文](12-Upgrading.zh.md) · [हिन्दी](12-Upgrading.hi.md)

## Upgrade von 2.2.1 auf 3.0.0

3.0.0 ist ein Breaking-Runtime-Release: **PHP 8.5.14+ ist erforderlich** (`composer.json` erfordert `php >= 8.5.14`, die CI läuft mit PHP 8.5.14). Installationen mit PHP 8.1–8.5.13 müssen zuerst aktualisiert werden.

1. Über 2.2.1 hinaus wurde keine zwingende Schemaänderung eingeführt; spielen Sie `../migrations/schema.sql` ein, falls noch nicht geschehen.
2. Prüfen Sie die neuen optionalen Konfigurationsblöcke: `blocked_ranges`, `whitelisted_paths`, `crawler_verification`, `geoip`, `rule_feed` und `admin.reject_breached_passwords`. Sie sind standardmäßig deaktiviert/leer.
3. `whitelisted_paths` passt jetzt nur auf kanonische Pfade in Origin-Form; kodierte, Dot-Segment-, Mehrfach-Schrägstrich- oder fehlerhafte URIs durchlaufen weiterhin die Payload-/Header-Prüfung. Prüfen Sie bestehende Einträge erneut.
4. `CurlTransport` löst jetzt öffentliche Zieladressen auf und pinnt sie, deaktiviert Umgebungsproxys, erfordert HTTPS und validiert Header. Eigene ausgehende Transporte, die nicht `CurlTransport` sind, sollten äquivalente SSRF-Regeln durchsetzen.
5. Um den signierten Regel-Feed zu nutzen, setzen Sie `rule_feed.public_key`/`url`/`cache_file` und führen Sie `php tools/rules-feed.php` per Cron aus; der Anforderungspfad verifiziert nur die Cache-Datei.
6. Um GeoIP-Ländersperrung zu nutzen, liefern Sie eine CSV mit `CIDR,ISO3166`-Zeilen und aktivieren `geoip`; unbekannte Länder scheitern offen.
7. `Support\WebAuthn` und `tools/malware-scan.php` sind additive Komponenten und ändern das bestehende Verhalten der Admin-Anmeldung nicht.

## Upgrade von 2.2.0 auf 2.2.1

2.2.1 ist ein abwärtskompatibles Sicherheitsrelease; alle Audit-Korrekturen V-01…V-14 sind enthalten.

1. Spielen Sie `../migrations/schema.sql` ein, wenn `auto_migrate = false`: Es fügt
   `php_shield_admin_login_attempts` (serverseitige Admin-Sperre) und `php_shield_totp_counters`
   (Einweg-TOTP-Schritte) hinzu. `php_shield_rate_counters` braucht keine DDL-Änderung; der Limiter schreibt jetzt
   eine Zeile pro Schlüssel/Fenster-Bucket und alte Zeilen werden ignoriert und normal bereinigt. Der Worker braucht jetzt
   explizite, nicht leere `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`.
2. Bestehende Sperren, die unter einer IPv4-gemappten IPv6-Schreibweise (`::ffff:1.2.3.4`) aufgezeichnet wurden, passen nicht mehr
   zum neuen kanonischen Schlüssel `1.2.3.4`. Prüfen Sie aktive Zeilen mit dem SELECT in `../migrations/schema.sql`
   und führen Sie sie unter dem gepunkteten IPv4-Schlüssel zusammen bzw. fügen Sie sie erneut hinzu; historische Vorfälle können wie aufgezeichnet bleiben.
3. Prüfen Sie `trusted_ips`: ungültige Einträge, nackte `0.0.0.0`/`::` und `/0`-Bereiche lösen jetzt
   `ConfigurationException` aus. `trusted_proxies` setzte dies bereits in 2.2 durch.
4. Aufrufer von `inspect()` erhalten jetzt standardmäßig `findings => ['security_policy_violation']` statt
   Regelnamen. Setzen Sie `'expose_findings' => true` nur, wenn ein Aufrufer von den alten Namen abhängt; das
   Vorfalljournal enthält immer die detaillierten Namen.
5. Wenn `PHP_SHIELD_CONFIG` außerhalb des Projekts zeigt, setzen Sie `PHP_SHIELD_CONFIG_DIR` auf sein erlaubtes
   Verzeichnis oder verschieben Sie es ins Projekt. Ungültige Überschreibungen werden abgelehnt (Admin 500, Worker 2).
6. `admin.totp_secret` wird bei der Konstruktion validiert (gültiges Base32, ≥16 dekodierte Bytes). Admin-Anmeldefehler
   werden jetzt auch serverseitig persistiert (überleben Sitzungsverlust), TOTP-Codes sind einmalig,
   und ein nicht verfügbarer Anmelde-Limiter/eine Sperre verweigert die Anmeldung mit 503. Konfigurieren Sie Monitoring für diesen
   absichtlichen fail-closed-Admin-Pfad; Besucheranfragen bleiben fail-open.
7. Ratenbegrenzung ist jetzt ein gewichtetes Zwei-Bucket-Sliding-Window (MySQL-Bucket-Zeilen; Redis-atomarer Lua-Hash).
   Redis-String-Schlüssel älterer Versionen werden beim ersten Gebrauch verworfen. Es ist keine Konfigurationsänderung
   nötig.

## Upgrade von 2.1 auf 2.2

2.2 ist abwärtskompatibel; keine API-Brüche erforderlich.

1. Spielen Sie `../migrations/schema.sql` ein: Der Datenbank-Limiter verwendet jetzt `php_shield_rate_counters`
   (atomarer Fixed-Window-Zähler). Die 2.1-Tabelle `php_shield_rate_limit` wird nicht mehr beschrieben und kann
   gelöscht werden, nachdem geprüft wurde, dass die neue Tabelle vorhanden ist. Wenn `auto_migrate` `true` ist, wird die neue Tabelle
   automatisch erstellt.
2. `public/admin/index.php` erfordert jetzt `DB_HOST`, `DB_USER`, `DB_PASS` und `DB_NAME` in der
   Umgebung — der Rückfall auf `root`/leeres Passwort ist entfernt.
3. Optional: `admin.allowed_ips`, `admin.totp_secret` setzen und `admin.login_limit` /
   `admin.login_window` prüfen; siehe `../config/production.php` für eine Voreinstellung.
4. Die Erkennung prüft jetzt Parameternamen, rohe Bodies/JSON (`scan_raw_body`), zusätzliche Header
   (`scan_headers`) und dekodiert Payloads bis zu dreimal; laufen Sie einen Tag im `monitor`, wenn Ihr Verkehr
   ungewöhnliches JSON oder Header enthält, und stimmen Sie `scan_headers` bei Bedarf ab.
5. `trusted_proxies` lehnt jetzt ungültige CIDRs und Catch-all-Bereiche (`0.0.0.0/0`, `::/0`) mit
   `ConfigurationException` ab; korrigieren Sie solche Einträge vor dem Deployment.

## Upgrade von SecurityMiddleware 1.x

2.0 ist ein absichtlicher Bruch. Der Paketname hat sich geändert, die Entscheidungsengine ist in eine eigene Klasse umgezogen, und
die Zustandsklasse hat die Fähigkeit zu erkennen verloren. Alles unten ist mechanisch außer dem letzten Punkt.

## Was sich geändert hat

| 1.x | 2.0 |
|---|---|
| Paket `deynekin/security-middleware` | Paket `paulmann/php-shield`, Namespace `Deynekin\PhpShield\` |
| `SecurityMiddleware::isRequestAllowed()` entschied | `Middleware\Shield::inspect()` entscheidet; `isRequestAllowed()` bleibt als boolesche Fassade |
| eine Klasse erkannte und speicherte | `Shield` erkennt, `SecurityMiddleware` speichert (ADR-005) |
| `ShieldFactory::create()` gab die Middleware zurück | gibt `Shield` zurück; `createWithComponents()` braucht kein MySQL |
| feste Sperrdauer für einen hohen Score | schweregradabhängige Lebensdauern |
| `BlockStoreInterface::block($ip, $reason)` | `block($ip, $reason, $severity)`; `countIncidents()` und `getRecentIncidents()` sind erforderlich |
| Standard-`mode` war `block`, `trusted_ips` umfasste private Bereiche | Standard `monitor`, nur Loopback |
| — | AbuseIPDB.com / AbuseIPDB.ru-Reputation |

## Den Einstiegspunkt migrieren

```php
// 1.x
$middleware = new SecurityMiddleware($config, $mysqli);
if (!$middleware->isRequestAllowed($_POST, $_SERVER)) {
    http_response_code(403);
    exit;
}
```

```php
// 2.0
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_POST + $_GET, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}
```

Wenn Sie nur den booleschen Wert brauchen, existiert `$shield->isRequestAllowed($request, $server)` weiterhin — aber Sie verlieren
den Grund, den Sie brauchen, wenn ein Benutzer sich beschwert.

## Zustandsaufrufe migrieren

```php
// 1.x
$middleware->blockIp($ip, 'scanner');
// 2.0
$shield->middleware()->blockIp($ip, 'scanner', SecurityMiddleware::SEVERITY_HIGH);
```

`recordIncident()`, `recordFailedAttempt()`, `activeBlocks()`, `stats()` und `cleanup()` sind unverändert in das
Zustandsobjekt umgezogen. Die Schweregradkonstanten leben auf `Middleware\SecurityMiddleware`
(`SEVERITY_LOW`, `SEVERITY_MEDIUM`, `SEVERITY_HIGH`, `SEVERITY_CRITICAL`).

## Einen eigenen Store migrieren

Implementieren Sie die neue Signatur und die zwei erforderlichen Vorfallmethoden:

```php
public function block(string $ip, string $reason, string $severity = 'medium'): void;
public function countIncidents(string $ip, int $seconds): int;
public function getRecentIncidents(int $limit): array;
```

Optionale Fähigkeiten bleiben optional: `FailedAttemptStoreInterface` und `MaintenanceStoreInterface`.
Ein Store, der nur `BlockStoreInterface` implementiert, funktioniert weiterhin — Zähler und Bereinigung sind einfach nicht
verfügbar.

## Schema-Migration

`auto_migrate` fügt die Spalte `severity` und die zwei neuen Tabellen hinzu. In der Produktion spielen Sie
`../migrations/schema.sql` ein und halten `auto_migrate = false`. Die Abweichung zwischen der Laufzeit-DDL und der
Schema-Datei (F-15) ist behoben, sodass beide Wege denselben Tabellensatz erzeugen.

## Die eine Sache, die Sie bewusst ändern sollten

Der Standardmodus ist jetzt `monitor`, und `trusted_ips` befreit keine privaten Bereiche mehr. Ein Deployment,
das sich auf die alten Standards verlassen hat, wird scheinbar „aufhören zu blockieren":

1. ein paar Tage im `monitor` laufen und das Journal lesen;
2. `trusted_ips` auf die Netzwerke setzen, denen Sie tatsächlich vertrauen — nicht weiter;
3. auf `block` wechseln.

Das ist die beabsichtigte Reihenfolge: Die 1.x-Standards blockierten entweder echte Benutzer oder befreiten ganze Netzwerke,
und beides sind Fehler, keine Features.
