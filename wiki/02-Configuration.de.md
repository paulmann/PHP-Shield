# Konfigurationsreferenz
[English](02-Configuration.md) · [Русский](02-Configuration.ru.md) · **Deutsch** · [Español](02-Configuration.es.md) · [中文](02-Configuration.zh.md) · [हिन्दी](02-Configuration.hi.md)

`../config/default.php` ist die kommentierte Referenz; jeder Standardwert unten ist daraus zitiert. Lesen Sie die
Konfiguration über `Support\Config` — ein falscher Typ, ein unbekannter Modus oder ein unbekannter Regelname löst
`Deynekin\PhpShield\Exception\ConfigurationException` aus, statt den Schutz stillschweigend zu deaktivieren.

## Schalter und Modi

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `enabled` | `true` | Hauptschalter für das gesamte Shield |
| `mode` | `monitor` | `monitor`, `challenge`, `block`; jeder andere Wert löst eine Ausnahme aus |
| `enable_content_scanning` | `true` | GET/POST-Payloads prüfen |
| `enable_header_scanning` | `true` | Request-Header prüfen (User-Agent und `scan_headers`) |
| `scan_request_uri` | `true` | auch `REQUEST_URI` prüfen: Parameter, die die Anwendung nie erreichen, treffen dennoch den Server |
| `scan_raw_body` | `true` | rohen Body prüfen; JSON wird rekursiv entpackt, der Aufrufer kann es als fünftes `inspect()`-Argument übergeben |
| `max_body_scan_bytes` | `65536` | hartes Limit für die Body-Prüfung; ein angegebener `Content-Length` darüber überspringt das Lesen von `php://input` vollständig |
| `scan_headers` | `HTTP_REFERER`, `HTTP_ORIGIN`, `HTTP_COOKIE`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_REAL_IP` | zusätzliche Request-Header, die mit jeder aktivierten Regel geprüft werden |
| `incident_throttle_seconds` | `600` | wiederholte Monitor-/Flag-Funde von einer Adresse werden höchstens einmal pro Fenster protokolliert |

## Schwellenwerte und Dauern

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `block_threshold` | `50` | Score, der im `block`-Modus blockiert |
| `challenge_threshold` | `30` | Score, der im `challenge`-Modus abgelehnt wird |
| `suspicious_threshold` | `20` | einmal pro 10 Minuten protokolliert, nie gesperrt |
| `expose_findings` | `false` | Namen passender Regeln in den `findings` der Entscheidung liefern; standardmäßig erhalten Aufrufer das generische `security_policy_violation` und Details bleiben im Vorfalljournal |
| `block_duration` | `3600` | Basis-Lebensdauer in Sekunden, multipliziert mit dem Schweregrad |
| `rate_limit_block_duration` | `300` | Sperre, die angewendet wird, wenn ein Ratenlimit überschritten wird |
| `max_failed_attempts` | `25` | fehlgeschlagene Anmeldungen, bevor eine Adresse einmalig gesperrt wird; `0` deaktiviert |

`severity_block_multipliers` ordnet dem Schweregrad einen Lebensdauer-Multiplikator zu: `low` 0.5, `medium` 1.0, `high`
4.0, `critical` 12.0. Mit der Standard-`block_duration` sind das 30 Minuten, 1 Stunde, 4 Stunden und 12
Stunden. Eine dauerhafte Sperre erfolgt nie automatisch.

## Adressen

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `trusted_ips` | `127.0.0.1`, `::1` | jede Adresse hier umgeht **alle** Prüfungen und wird nie gezählt; ungültige Einträge, nackte `0.0.0.0`/`::` und Catch-all-`/0`-Bereiche lösen bei der Konstruktion `ConfigurationException` aus |
| `trusted_proxies` | leer | nur diese dürfen `X-Forwarded-For` / `X-Real-IP` setzen; die Kette wird von rechts nach links gelesen; ungültige Bereiche und Catch-all-Bereiche (`0.0.0.0/0`, `::/0`) lösen `ConfigurationException` aus |
| `blocked_ranges` | leer | exakte IPs, CIDR, IPv4-Wildcard-/Gruppenbereiche (`192.0.2.*`, `192.0.2.[1-100]`) und lineare Bereiche (`192.0.2.1-192.0.2.100`), geprüft vor dem Block-Store |
| `whitelisted_paths` | leer | kanonische URL-Pfadmuster (`/health`, `/api/public/*`), die die Payload-/Header-Prüfung überspringen; Ratenlimits, Sperren, GeoIP, Crawler-Prüfung und Reputation gelten weiterhin; kodierte, Traversal- oder Pfade mit wiederholten Schrägstrichen werden nie freigegeben |
| `crawler_verification.enabled` | `false` | FCrDNS-Prüfung beanspruchter Crawler (fügt DNS-Abfragen in den Anforderungspfad ein; Ergebnisse im Reputations-Cache zwischengespeichert) |
| `crawler_verification.cache_ttl` | `3600` | Sekunden, für die ein Crawler-Prüfungsergebnis zwischengespeichert wird |
| `geoip.enabled` | `false` | Ländersperrung aus lokaler GeoIP-CSV aktivieren (siehe [Zusätzliche Schutzmaßnahmen](16-Additional-Protections.de.md)) |
| `geoip.database_path` | leer | CSV mit `CIDR,ISO3166`-Zeilen (IPv4- und IPv6-CIDR) |
| `geoip.blocked_countries` | `[]` | ISO-Alpha-2-Codes, die mit `403 country_blocked` abgelehnt werden (im `monitor` protokolliert) |
| `geoip.allowed_countries` | `[]` | eine nicht leere Allowlist beschränkt den Zugang auf diese Länder |
| `rule_feed.enabled` | `false` | signierte Zusatzregeln aus dem zwischengespeicherten Ed25519-Envelope laden |
| `rule_feed.url` | leer | HTTPS-Feed-URL, die von `tools/rules-feed.php` verwendet wird |
| `rule_feed.public_key` | leer | Base64-Ed25519-Public-Key (32 Bytes) |
| `rule_feed.cache_file` | leer | lokale Cache-Datei, die im Anforderungspfad gelesen und verifiziert wird |
| `rule_feed.max_rules` | `200` | maximale Anzahl Regeln aus einem Envelope |
| `rule_feed.timeout` | `2` | Timeout für die Feed-Aktualisierung in Sekunden |

Halten Sie beide Listen kurz. Ein `trusted_ips`-Eintrag, den ein Client über einen gefälschten Forwarded-Header erreichen kann, ist eine vollständige Umgehung — dieser Fehler bestand in 1.x und wird jetzt durch `IpResolverTest` abgedeckt.

## Ratenlimits

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Jeder Eintrag ist `['limit' => int, 'window' => seconds]` und wird pro Adresse und Endpunkt angewendet. Siehe
[Ratenbegrenzung](07-Rate-Limiting.de.md) für die Backends.

## Erkennungsregeln

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `enabled_rules` | alle vierzehn | `sql_injection`, `xss`, `command_injection`, `path_traversal`, `file_inclusion`, `suspicious_header`, `xxe`, `ssti`, `nosql_injection`, `deserialization`, `webshell`, `header_injection`, `ssrf`, `probe_path`; ein unbekannter Name löst eine Ausnahme aus |
| `rules.<name>.enabled` | `true` | Schalter pro Regel, um abzustimmen, ohne die Registry zu bearbeiten |

Regelscores und Muster: [Erkennungsregeln](03-Detection-Rules.de.md).

## IP-Reputation

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `ip_reputation.enabled` | `false` | Reputation kostet Kontingent und Netzwerkzeit; aktivieren Sie sie gezielt |
| `ip_reputation.block_score` | `75` | `abuseConfidenceScore`, der blockiert |
| `ip_reputation.flag_score` | `25` | Score, der nur protokolliert wird |
| `ip_reputation.cache_ttl` | `86400` | Sekunden, für die eine zwischengespeicherte Antwort vertrauenswürdig ist |
| `ip_reputation.max_age_days` | `90` | an die API gesendete `maxAgeInDays` |
| `ip_reputation.timeout` | `2` | Timeout pro Anfrage in Sekunden |
| `ip_reputation.circuit_breaker.failures` | `5` | aufeinanderfolgende Fehler, bevor ein Provider übersprungen wird |
| `ip_reputation.circuit_breaker.cooldown` | `120` | Sekunden, für die der fehlerhafte Provider übersprungen wird |
| `ip_reputation.max_queue` | `10000` | hartes Limit für die wartende Warteschlange; `0` = unbegrenzt |
| `ip_reputation.providers[]` | `.com`, dann `.ru` | werden der Reihe nach versucht; Schlüssel kommen aus `api_key_env` |

Vollständiges Verhalten, Kontingentbehandlung und Rückfallkette: [IP-Reputation](04-IP-Reputation.de.md).

## Speicher und Rate-Limiter

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `auto_migrate` | `true` | Tabellen beim ersten Gebrauch erstellen; in der Produktion `false` setzen und `../migrations/schema.sql` einspielen (`../config/production.php` macht das) |
| `rate_limiter` | `database` | `database` oder `redis`; jeder andere Wert löst eine Ausnahme aus |
| `redis.host`, `redis.port` | `127.0.0.1`, `6379` | Verbindung für `RedisRateLimiter` |
| `redis.password` | `null` | im Dashboard-Dump maskiert |
| `redis.database` | `0` | Redis-Datenbankindex |
| `redis.prefix` | `phpshield:rl:` | Schlüsselpräfix |

## Admin

| Schlüssel | Standard | Hinweise |
|---|---|---|
| `admin.enabled` | `true` | Verfügbarkeit des Dashboards |
| `admin.username` | `admin` | Anmeldename |
| `admin.password_hash` | leer | `password_hash()`-Ausgabe; leer **deaktiviert die Anmeldung vollständig** |
| `admin.session_name` | `php_shield_admin` | Name des Session-Cookies |
| `admin.session_timeout` | `3600` | Leerlauf-Timeout in Sekunden |
| `admin.cookie_samesite` | `Strict` | `Strict`, `Lax` oder `None` |
| `admin.cookie_secure` | `null` | `null` entscheidet anhand von `$_SERVER['HTTPS']` |
| `admin.login_limit` | `5` | Anmeldeversuche pro IP pro Fenster über den Rate-Limiter; der Admin-Pfad ist bei Limiter-Fehlern fail-closed |
| `admin.login_window` | `300` | Anmelde-Drosselfenster in Sekunden |
| `admin.totp_secret` | leer | optionales Base32-TOTP-Geheimnis (RFC 6238, 30 s, 6 Ziffern), das auf mindestens 16 Bytes dekodiert werden muss; akzeptierte Zeitschritte sind einmalig |
| `admin.allowed_ips` | leer | IP-Allowlist des Dashboards; leer bedeutet deaktiviert und zeigt eine Warnung im Panel |
| `admin.reject_breached_passwords` | `false` | optionale Have-I-Been-Pwned-k-Anonymitätsprüfung bei der Admin-Anmeldung; benötigt `ext-curl` und scheitert offen bei Provider- oder Cache-Fehlern |

Das Dashboard benötigt außerdem `DB_HOST`, `DB_USER`, `DB_PASS` und `DB_NAME` in der Umgebung; es gibt
keinen Rückfall auf `root` oder ein leeres Passwort.

Fehlgeschlagene Admin-Anmeldungen werden serverseitig in `php_shield_admin_login_attempts` gezählt (Schlüssel
`admin_login:<client IP>`, fünf Fehlschläge → fünfminütige Sperre); die Sitzungssperre bleibt als
zusätzliche Schutzschicht. Ein Fehler des Limiters oder Lockout-Speichers führt dazu, dass `authenticate()` die Anmeldung verweigert und
den Ausfall protokolliert, statt stillschweigend offen zu scheitern.

Das Dashboard und `tools/reputation-worker.php` akzeptieren `PHP_SHIELD_CONFIG` nur, wenn dessen
`realpath()` innerhalb des Projektstamms oder innerhalb eines vom Operator freigegebenen, durch
`PHP_SHIELD_CONFIG_DIR` benannten Verzeichnisses liegt. Eine ungültige Überschreibung wird protokolliert und abgelehnt (Admin: HTTP 500; Worker:
Exit 2). Siehe auch [Reverse-Proxys](09-Reverse-Proxies.de.md) für die Regeln zu Weiterleitungs-Headern.

## Eine produktionsnahe Konfiguration

`../config/production.php` ist eine Voreinstellung mit `mode = block`, `auto_migrate = false`,
`admin.cookie_secure = true` und umgebungsgesteuerten `trusted_proxies`, Admin-Hash, TOTP-Geheimnis und
Allowlist:

```php
$config = require 'config/production.php';
```

Gleichwertig von Hand:

```php
$config = require 'config/default.php';

$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['rate_limiter'] = 'redis';
$config['trusted_ips'] = ['10.20.0.0/24'];          // your own network, nothing else
$config['trusted_proxies'] = ['10.0.0.5'];          // exactly the proxies in front of PHP
$config['ip_reputation'] = array_merge($config['ip_reputation'], [
    'enabled' => true,
]);
$config['admin']['password_hash'] = getenv('PHP_SHIELD_ADMIN_HASH');
$config['admin']['totp_secret'] = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');
$config['admin']['allowed_ips'] = ['10.20.0.0/24'];
```

Schlüssel leben nie in der Datei: `api_key_env` benennt eine Umgebungsvariable, und der Passwort-Hash kommt
aus der Umgebung oder einer Datei außerhalb des Document Root.
