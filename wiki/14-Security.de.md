# Sicherheit
[English](14-Security.md) · [Русский](14-Security.ru.md) · **Deutsch** · [Español](14-Security.es.md) · [中文](14-Security.zh.md) · [हिन्दी](14-Security.hi.md)

## Was die Bibliothek zusichert

- Vertrauenswürdige Adressen werden nie gesperrt und nie gezählt.
- Eine einzelne Erkennung führt nie zu einer dauerhaften Sperre.
- Infrastrukturfehler (Datenbank, Redis, Reputations-API) blockieren einen Besucher auf dem
  Anforderungspfad nie; sie werden protokolliert. Die Admin-Anmeldung ist die bewusste fail-closed-Ausnahme:
  Ein nicht verfügbarer Anmelde-Limiter oder persistenter Sperrspeicher verweigert die Anmeldung
  (HTTP 503) und wird protokolliert.
- Geheimnisse werden nie in Protokolle geschrieben oder vom Dashboard angezeigt; Vorfallkontext wird redigiert,
  und Admin-Aktionen werden als `admin_*`-Einträge journalisiert.
- Die Admin-Anmeldung wird per IP und durch einen serverseitigen Fehlerzähler gedrosselt (dazu die
  Sitzungssperre als Defense in Depth), CSRF-Tokens rotieren nach Zustandsänderungen, und optionales
  TOTP-2FA wird durchgesetzt, wenn es konfiguriert ist; akzeptierte TOTP-Zeitschritte sind einmalig.

Das sind die Invarianten, gegen die eine Änderung getestet wird. `ShieldTest`, `SecurityMiddlewareTest` und
`AdminDashboardTest` kodieren sie.

## Schwachstelle melden

Kein öffentliches Issue eröffnen. Nutzen Sie das private Meldeverfahren von GitHub für dieses Repository
(<https://github.com/paulmann/PHP-Shield/security/advisories/new>) und geben Sie an:

- betroffene Version, eine Reproduktion (Anfrage-Payload oder Konfiguration), beobachtetes und erwartetes
  Verhalten sowie ob das Problem aus der Ferne ausnutzbar ist;
- eine erste Antwort erfolgt innerhalb von drei Werktagen.

Bitte lassen Sie ein angemessenes Zeitfenster für die Veröffentlichung eines Fixes, bevor Sie Details
publizieren. Die Nennung erfolgt in `CHANGELOG.md`, sofern Sie nicht anonym bleiben möchten. Vollständige
Richtlinie: [SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md).

## Die Prüfung zu 2.0.0 in einer Tabelle

| ID | Schweregrad | Befund | Status |
|---|---|---|---|
| F-01 | High | `X-Forwarded-For` wurde von links gelesen: Ein Client konnte seine eigene Adresse wählen und, passend zu `trusted_ips`, jede Prüfung umgehen | Behoben |
| F-02 | High | Dashboard: kein CSRF-Token für Sperren/Entsperren/Abmelden, keine Anmeldedrosselung, Session-ID nicht neu erzeugt, Cookies ohne `SameSite`/`HttpOnly` | Behoben |
| F-03 | High | Das Dashboard gab die gesamte Konfiguration aus, einschließlich Passwort-Hash und Redis-Passwort | Behoben |
| F-04 | Medium | `json_encode(..., JSON_THROW_ON_ERROR)` auf vom Angreifer kontrolliertem Kontext: Ein ungültiges UTF-8-Byte löste eine Exception innerhalb der Bedrohungsbehandlung aus | Behoben |
| F-05 | Medium | `mysqli_result` ungeprüft verwendet — `fetch_assoc()` auf `false` war ein fataler Fehler | Behoben |
| F-06 | Medium | `CREATE TABLE IF NOT EXISTS` lief bei jeder Anfrage (DDL im Konstruktor) | Behoben (`auto_migrate`, Produktionsstandard aus) |
| F-07 | Medium | Prozent-kodierte Payloads wurden vor dem Abgleich nicht dekodiert; `REQUEST_URI` wurde nie geprüft | Behoben |
| F-08 | Medium | Standardmodus war `block`; Standard-`trusted_ips` nahm alle privaten Bereiche aus | Behoben |
| F-09 | Medium | Eine Ratenlimit-Überschreitung sperrte für eine Stunde, selbstverschuldetes DoS hinter NAT | Behoben (300 s) |
| F-10 | Medium | Ein unbekannter `mode` deaktivierte stillschweigend die Sperrung; Typen wurden blind gecastet | Behoben (`Support\Config` wirft) |
| F-11 | Low | Ablauf einer Sperre nutzte PHPs Uhr, wurde aber mit MySQLs `NOW()` verglichen — frische Sperren liefen sofort ab | Behoben (Datenbankuhr) |
| F-12 | Low | Keine Validierung von Header-Namen/-Werten in `SecurityHeaders` (Response Splitting) | Behoben |
| F-13 | Low | Unbegrenzte Rekursion in `PayloadRedactor` | Behoben |
| F-14 | Low | Das Backtick-Muster traf jeden Inline-Code in Prosa | Behoben |
| F-15 | Low | `migrations/schema.sql` wich von der Laufzeit-DDL ab | Behoben |
| F-16 | Low | `src/Admin` war von PHPStan ausgeschlossen — die Datei mit der meisten Logik war am wenigsten geprüft | Behoben |
| F-17 | Info | `PHP_SELF` in einem `Location`-Header; `@new mysqli`, das bei PHP ≥ 8.1 wirft statt zurückzukehren | Behoben |

Alle siebzehn sind geschlossen, und jeder behobene Defekt hat einen Regressionstest. Die vollständige Prüfung,
mit der Verifikationstabelle und den Live-Messungen, steht in
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md).

## Die Prüfung zu 2.2.0 in einer Tabelle

| ID | Schweregrad | Befund | Status |
|---|---|---|---|
| S-01 | High | Signaturregeln waren mit SQL-Kommentaren, Versionskommentaren, zeitbasierten Funktionen, `CHAR()`/`CONCAT()`, `on*`-Handlern, `data:`/`srcdoc`, kodiertem Traversal und Stream-Wrappern umgehbar | Behoben (erweiterte Regeln + adversarial tests) |
| S-02 | High | Admin-Anmeldung übersprang die CSRF-Validierung; das CSRF-Token rotierte nach Sperren/Entsperren nicht | Behoben |
| S-03 | High | Admin-DB-Zugangsdaten fielen auf `root`/ein leeres Passwort zurück | Behoben (alle `DB_*`-Variablen erforderlich) |
| S-04 | High | Admin-Anmeldedrosselung war nur sitzungsbasiert; kein Admin-Audit-Protokoll; keine 2FA-Option | Behoben (IP-Ratenlimit, `admin_*`-Journal, optionales TOTP) |
| S-05 | Medium | Doppelte/dreifache URL-Kodierung und HTML-Entities umgingen die Erkennung; Parameternamen, roher Body/JSON und Zusatz-Header wurden nicht geprüft | Behoben |
| S-06 | Medium | `challenge_threshold` wurde im `challenge`-Modus ignoriert | Behoben |
| S-07 | Medium | `trusted_proxies` akzeptierte `0.0.0.0/0`/`::/0` und ungültige CIDRs — vollständiges Client-IP-Spoofing bei Fehlkonfiguration | Behoben (`ConfigurationException`) |
| S-08 | Medium | Monitor-/Flag-Funde konnten das Vorfalljournal fluten | Behoben (`incident_throttle_seconds`, Array-Obergrenzen) |
| S-09 | Medium | Die Reputationswarteschlange konnte unbegrenzt wachsen | Behoben (`ip_reputation.max_queue`) |
| S-10 | Medium | `DatabaseRateLimiter` fügte eine Zeile pro Anfrage ein; Lesen-dann-Einfügen war nicht atomar | Behoben (atomare Zählertabelle mit festen Fenstern) |
| S-11 | Medium | Die Dashboard-Allowlist war standardmäßig aus, ohne Warnung | Behoben (Panel-Warnung, Produktions-Preset) |
| S-12 | Medium | Das Admin-Dashboard führte DDL unabhängig von `auto_migrate` aus; kein Produktions-Preset | Behoben |
| S-13 | Low | Eine temporäre Sperre mit Dauer `0`/`null` wurde dauerhaft | Behoben |
| S-14 | Low | `PayloadRedactor` verpasste mehrere sensible Schlüsselformen | Behoben |
| S-15 | Low | Der Admin-`Location`-Header nutzte unbereinigte `REQUEST_URI`; kein strenger Sitzungsmodus | Behoben |

Alle fünfzehn sind geschlossen und durch Regressionstests abgedeckt.

## Das externe Audit zu 2.2.1 in einer Tabelle

| ID | Schweregrad | Befund | Status |
|---|---|---|---|
| V-01 | High | Fehlerhafte Forwarded-Hops wurden übersprungen; Vorfällen fehlte die rohe Peer-Adresse | Behoben: strikter Rechts-nach-links-Lauf mit `REMOTE_ADDR`-Rückfall; Vorfallkontext enthält `client_ip` und `remote_addr` |
| V-02 | High | Die Admin-Brute-Force-Sperre lag in der Sitzung des Angreifers; der Limiter scheiterte offen | Behoben: persistente `php_shield_admin_login_attempts`-Sperre; fail-closed strikter Limiter bei Admin-Anmeldung (503 + Protokoll); Sitzungssperre bleibt |
| V-03 | High | Wiederholte TOTP-Codes wurden im Toleranzfenster akzeptiert | Behoben: atomare Beanspruchung des höchsten Schritts pro Geheimnis in `php_shield_totp_counters` (Sitzungs-Rückfall); gleicher Code abgelehnt, nächster Schritt akzeptiert |
| V-04 | Medium | Vorrang von `X-Real-IP` war nicht festgelegt / Proxy-Überschreibregeln unklar | Behoben: nur verwenden, wenn XFF fehlt; Tests und Dokumentation legen Nicht-Proxy-/XFF-vorhanden-Fälle fest; `X-Real-IP` überschreiben |
| V-05 | Medium | `PHP_SHIELD_CONFIG` konnte jede PHP-Datei laden | Behoben: `ConfigPath` verlangt `realpath()` innerhalb des Projektwurzel oder von `PHP_SHIELD_CONFIG_DIR`; ungültige Überschreibung abgelehnt/protokolliert |
| V-06 | Medium | Ungültiges TOTP-Geheimnis scheiterte stillschweigend | Behoben: `ConfigurationException`, sofern kein gültiges Base32 mit ≥16 dekodierten Bytes |
| V-07 | Medium | Dekodierkandidaten konnten ohne Byte-Budget wachsen | Behoben: Gesamtbyte-Budget vom Vierfachen der Eingabe + Obergrenze von 24 Schritten, kein Duplikat-/Nur-NUL-Zweig |
| V-08 | Low | Aufrufer sichtbare `findings` legten Regelnamen offen | Behoben: standardmäßig generisches `security_policy_violation`; `expose_findings = true` stellt Namen wieder her; Journal behält Details |
| V-09 | Low | Backtracking bei SQL-Regex `CASE WHEN … THEN` | Behoben: gezähmte possessiv-e Lücke, kein Backtracking; Long-Tail- und Matching-Tests |
| V-10 | Low | Übermäßig große Anfrage-Bodys wurden vor der Kürzung gelesen | Behoben: deklarierte `Content-Length` über dem Scan-Limit überspringt `php://input` |
| V-11 | Low | IPv4-gemapptes IPv6 hatte einen anderen Speicherschlüssel | Behoben: kanonisches `inet_ntop(inet_pton())`; `::ffff:1.2.3.4` → `1.2.3.4`; Migrationshinweis in `migrations/schema.sql` |
| V-12 | Low | Feste Fenster erlaubten Grenz-Bursts; Redis Increment/Expire nicht atomar | Behoben: gewichtete Sliding-Windows, MySQL-Buckets pro Fenster und atomare Redis-Lua-Hash-Aktualisierung |
| V-13 | Low | Der Reputations-Worker fiel auf root-/Leerpasswort-Standards zurück | Behoben: explizit nicht leere `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`; fehlende Variablen beenden mit Exit-Code 2 |
| V-14 | Info | `trusted_ips` akzeptierte unspezifizierte und `/0`-Einträge | Behoben: sofortige Validierung, `ConfigurationException` für ungültige/unspezifizierte/Catch-all-Einträge |

Alle vierzehn sind mit Regressionstests geschlossen; die vollständige Tabelle und die Verifikationsbefehle stehen in
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md).

## Paritäts-Ergänzungen zu Wordfence / iya.ru (3.0.0)

- **Erkennung:** acht neue Regeln (`xxe`, `ssti`, `nosql_injection`, `deserialization`,
  `webshell`, `header_injection`, `ssrf`, `probe_path`) schließen die Lücken, die in den Wordfence-WAF-Kategorien
  und in iya.ru `ThreatDetection`/dem alten `HackDetection` gefunden wurden.
- **Zugriffskontrolle:** `blocked_ranges` unterstützt exakte, CIDR-, Wildcard- und lineare IP-Bereiche;
  `whitelisted_paths` überspringt das Scannen explizit gelisteter URLs, ohne Ratenlimits, Sperren oder
  Reputation abzuschalten.
- **Crawler-Verifikation:** `Ip\CrawlerVerifier` prüft angegebene Suchmaschinen-Crawler per FCrDNS
  und cached das Ergebnis; gefälschte Crawler-User-Agents werden journalisiert oder gesperrt.
- **Anmelde-Härtung:** optionale HIBP-Prüfung auf geleakte Passwörter, `Support\PasswordPolicy`,
  `Support\PasswordHasher` (Argon2id), dazu der bestehende TOTP-Replay-Schutz und die persistente
  Sperre.
- **Schutz ausgehender Verbindungen:** `Ip\SsrfGuard` lehnt private/Loopback-/Metadata-Ziele ab und
  wird von `CurlTransport` durchgesetzt.
- **Malware-Scanning:** `Scanner\MalwareScanner` und `tools/malware-scan.php` erkennen Webshell-
  Signaturen und verschleierte Ausführung in Anwendungsbäumen, ohne Dateien zu verändern.
- **GeoIP-Ländersperre:** `GeoIp\CsvCountryResolver` mit `geoip.blocked_countries` / `allowed_countries`; unbekannte Länder scheitern offen.
- **WebAuthn/Passkeys:** `Support\WebAuthn` verifiziert ES256/RS256-Registrierung und -Assertions mit Challenge-, Origin-, RP-ID- und Signaturzählerprüfung (Attestation Statements werden bewusst nicht validiert).
- **Signierter externer Regel-Feed:** `Detection\RuleFeed` verifiziert Ed25519-Envelopes aus `rule_feed.cache_file` auf dem Anforderungspfad; `tools/rules-feed.php` führt die Netzwerkaktualisierung durch.
- **Laufzeit:** PHP 8.5.14+ ist erforderlich; PHPStan 2.2+ und CI laufen auf PHP 8.5.14.

### Audit-Befunde zu 3.0.0

| ID | Schweregrad | Befund | Status |
|---|---|---|---|
| W-01 | High | `whitelisted_paths` konnte nicht-kanonische, kodierte oder Dot-Segment-URIs treffen (und fehlerhafte URIs fielen auf `/` zurück), wodurch das Scannen übersprungen wurde | Behoben: `PathMatcher::matchesRequestUri()` lehnt `%`, `..`, `//`, Backslash, Steuerzeichen und nicht-origin-formige URIs ab; Regressionstests hinzugefügt |
| W-02 | Medium | `CurlTransport` validierte DNS zur Prüfzeit und ließ cURL erneut auflösen (DNS-Rebinding), und beachtete Umgebungs-Proxys | Behoben: `SsrfGuard::resolveSafeUrl()` liefert geprüfte öffentliche Adressen; `CurlTransport` pinnt sie mit `CURLOPT_RESOLVE`, deaktiviert Proxys und verlangt HTTPS |
| W-03 | Medium | Header-Namen/-Werte wurden ohne CRLF-Validierung verkettet | Behoben: `CurlTransport` lehnt ungültige Header-Namen und CR/LF/NUL-Werte vor dem Senden ab |
| W-04 | Low | HIBP-Cache-Exceptions konnten die Admin-Anmeldung brechen, statt offen zu scheitern | Behoben: `BreachedPasswordChecker` fängt Cache-`Throwable` ab und gibt weiterhin die Provider-Antwort zurück |
| W-05 | Low | PHP 8.5 hat `curl_close()` deprecated und eine Deprecation-Warnung ausgegeben | Behoben: der No-op-Aufruf wurde entfernt |

Alle fünf sind mit Unit-Tests geschlossen; Details stehen in `docs/security-review.md`.

### Befunde des Deep-Audits zu 3.0.1

| ID | Schweregrad | Befund | Status |
|---|---|---|---|
| D-01 | Critical | Unauthentifizierte `block`/`unblock`-POST-Aktionen im Admin-Dashboard passierten die CSRF-Validierung vor der Authentifizierung | Behoben: Authentifizierung ist in `index.php` und in `AdminDashboard::blockIp()`/`unblockIp()` erforderlich |
| D-02 | High | `REQUEST_URI` konnte eine externe oder Dot-Segment-`Location`-Umleitung erzeugen | Behoben: `safeRedirectPath()` lehnt scheme-relative, Backslash-, Steuer-, kodierte Trennzeichen-/Punkt- und `..`-Ziele ab |
| D-03 | High | Das Command-Injection-Subshell-Regex konnte bei präparierter Eingabe quadratisch backtracken | Behoben: begrenzte Quantoren für Subshell/Backtick/`${IFS}`, Regressionstest zur Laufzeit hinzugefügt |
| D-04 | High | GeoIP-/Crawler-Prüfungen liefen vor den Ratenlimits; GeoIP-Anfragen im Block-Modus konnten das Vorfalljournal fluten | Behoben: Ratenlimits laufen zuerst; Journal-Schreibvorgänge werden in jedem Modus gedrosselt |
| D-05 | Medium | `challenge`-Modus erzeugte Sperren bei schlechter Reputation und verdächtigen User-Agent-Funden | Behoben: beide liefern `403 challenge_required` ohne Sperre |
| D-06 | Medium | WebAuthn-CBOR-Rekursion, übergroße Payloads, fehlendes UP-Flag und schwache RSA-Schlüssel | Behoben: Tiefen-/Größenlimits, `UP+AT` bei Registrierung erforderlich, RSA >= 2048 Bit |
| D-07 | Medium | NUL-Bytes übersprangen den Malware-Scan vollständig | Behoben: NUL-Bytes werden vor dem Scannen entfernt |
| D-08 | Medium | Verschachtelte Konfigurations-Getter gaben bei vorhandenen Werten mit falschem Typ stillschweigend Standardwerte zurück | Behoben: `ConfigurationException` wird bei falschen Typen geworfen |
| D-09 | Medium | Exceptions von Reputations-Cache/Warteschlange entkamen `lookup()` in den Anforderungspfad | Behoben: `lookup()` fängt `Throwable` ab, protokolliert und gibt `null` zurück |
| D-10 | Low | camelCase-Kartenschlüssel und `...[truncated]`-Suffixe als Umgehungen in `PayloadRedactor` | Behoben: zusätzliche sensible Tokens/Teilzeichenketten und erneute Längenprüfung |
| D-11 | Medium | GeoIP-CSV-Parsing und Regel-Feed-Re-Verifikation bei jeder Anfrage | Behoben: begrenzte In-Process-Caches nach Pfad/mtime/Größe; sodium wird bei der Konstruktion geprüft |
| D-12 | Low | Nicht-kanonischer exakter IPv6-Bereich traf die kanonische Adresse nicht | Behoben: exakte Bereiche werden kanonisiert |
| D-13 | Low | `admin.allowed_ips` akzeptierte Catch-all-/unspezifizierte Adressen | Behoben: solche Einträge werfen `ConfigurationException` |

Alle dreizehn sind mit Regressionstests geschlossen; die Verifikation lief auf PHP 8.5.14 (296 Tests, 816 Assertions,
PHPStan Stufe max 0 Fehler, Coding Standard sauber). WebAuthn-Attestation-Statements bleiben bewusst
unvalidiert, wie im Restrisiko 15 dokumentiert.

## Restrisiken — vor dem Deployment lesen

1. **Signaturerkennung ist keine WAF.** Verschleierte, aber syntaktisch legale Payloads kommen weiter durch;
   2.2 erweiterte die Muster und die Dekodierungstiefe, verwandelte die Bibliothek aber nicht in einen Parser.
   Prepared Statements und Ausgabe-Encoding stehen an erster Stelle; diese Bibliothek ist die Schicht, die den Lärm bemerkt.
2. **Reputation ist beratend.** Unterhalb von `block_score` blockiert nichts, per Design — ein schlechter Eintrag
   in einer Drittanbieter-Datenbank darf keinen Besucher aussperren.
3. **Fail-open ist ein Kompromiss** (ADR-006). Während eines Datenbankausfalls wird keine neue Sperre aufgezeichnet,
   sodass ein Angriff, der während des Ausfalls beginnt, nicht in Erinnerung bleibt.
4. **AbuseIPDB.ru ist vertraglich verifiziert, nicht live.** Der Host antwortete am 2026-11-07 nicht; Parser,
   URL, `Key:`-Header und die 401/422/429-Behandlung sind durch Fixtures abgedeckt. Führen Sie
   `tools/live-abuseipdb.php <ip> --provider=ru` erneut aus, sobald der Dienst erreichbar ist.
5. **Redis-Ausfall liefert „erlaubt" für Besucherverkehr.** Dokumentiert; der Admin-Anmeldepfad nutzt
   die strikte Fähigkeit und scheitert stattdessen geschlossen.
6. **Beide Ratenbegrenzer nutzen eine gewichtete Zwei-Bucket-Approximation** mit einem nachfolgenden Lesevorgang,
   kein exaktes Zeitstempel-Log pro Anfrage. Sie beseitigt die vollständige Grenzverdopplung; nutzen Sie Redis
   für atomare Präzision über mehrere Worker.
7. **`scan_raw_body` liest `php://input` nur in Web-SAPIs** (oder wenn der Aufrufer den Body als fünftes
   Argument von `inspect()` übergibt); `max_body_scan_bytes` kürzt lange Bodys.
8. **TOTP-2FA und die IP-Allowlist sind optional.** Das Dashboard warnt, solange `admin.allowed_ips` leer
   ist, und setzt TOTP nur durch, wenn `admin.totp_secret` konfiguriert ist; setzen Sie beides in der Produktion.
9. **Die Admin-Authentifizierung ist fail-closed.** Wenn der Ratenbegrenzer, der Admin-Sperrspeicher oder
   der TOTP-Replay-Speicher nicht erreichbar ist, wird die Anmeldung verweigert und protokolliert. Halten Sie
   das Schema migriert und beobachten Sie den 503-Pfad; Besucherverkehr behält den Fail-open-Vertrag aus ADR-006.
10. **Die Crawler-Verifikation führt DNS-Abfragen durch**, wenn `crawler_verification.enabled` true ist;
    halten Sie sie aus, es sei denn Sie brauchen FCrDNS-Prüfungen, und bemessen Sie
    `crawler_verification.cache_ttl` entsprechend.
11. **`whitelisted_paths` deaktiviert das Payload-/Header-Scannen für diese Pfade.** Halten Sie die Liste minimal
    und nehmen Sie nie Pfade auf die Whitelist, die Benutzereingaben ohne Validierung auf Anwendungsebene akzeptieren.
12. **Der Malware-Scanner ist signaturbasiert** (wie die lokalen Signaturen von Wordfence ist er eine Schicht,
    keine Garantie); prüfen Sie Funde manuell, bevor Sie Dateien entfernen oder umschreiben.
13. **Die GeoIP-Ländersperre vertraut der lokalen CSV-Datenbank.** Halten Sie die Datei aktuell, eingeschränkt
    und schreibgeschützt; eine fehlende oder veraltete Datei kann falsche Länder erlauben oder ablehnen. Unbekannte Länder scheitern offen.
14. **Der externe Regel-Feed muss signiert sein.** Behandeln Sie den Ed25519-Privatschlüssel als Produktions-Schlüsselmaterial;
    nur der öffentliche Schlüssel gehört in die Konfiguration, und die Cache-Datei darf für den Web-Benutzer nicht beschreibbar sein.
15. **WebAuthn-Attestation wird nicht validiert.** Die Registrierung muss eine authentifizierte Admin-Aktion erfordern,
    Anmeldedaten und Signaturzähler müssen serverseitig gespeichert werden, und Origin/RP-ID müssen zur Website passen.
16. **Der SSRF-gepinnte Transport ist nur direkt.** `CurlTransport` deaktiviert Umgebungs-Proxys; Deployments,
    die einen ausgehenden Proxy benötigen, sollten einen eigenen `HttpTransportInterface` mit äquivalenten Prüfungen bereitstellen.

## Härtung eines Deployments

Die [Checkliste für den Produktivbetrieb](10-Production-Checklist.de.md) ist die operative Fassung dieser Seite. Die
drei wichtigsten Punkte:

- `trusted_ips` und `trusted_proxies` minimal halten und mit einem gefälschten Header prüfen;
- Schlüssel in der Umgebung halten, nie im Baum — und nie in der Konfigurationsdatei des Dashboards;
- das Dashboard hinter die Zugriffskontrolle des Webservers stellen, nicht nur hinter sein Passwort.
