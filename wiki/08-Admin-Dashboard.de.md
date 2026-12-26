# Admin-Dashboard
[English](08-Admin-Dashboard.md) · [Русский](08-Admin-Dashboard.ru.md) · **Deutsch** · [Español](08-Admin-Dashboard.es.md) · [中文](08-Admin-Dashboard.zh.md) · [हिन्दी](08-Admin-Dashboard.hi.md)

`public/admin/index.php` ist ein Einzeldatei-Dashboard über derselben State-API, die die Anwendung verwendet.

Es zeigt:

- Statistiken: Vorfälle nach Typ und Schweregrad, Top-Adressen, Anzahl aktiver Sperren;
- die aktiven Sperren, mit der Möglichkeit, manuell zu sperren und zu entsperren;
- die effektive Konfiguration mit maskierten Passwörtern, Tokens und Schlüsseln.

## Sicherheitsmodell

| Kontrolle | Verhalten |
|---|---|
| Authentifizierung | `admin.username` plus `admin.password_hash`; ein leerer Hash deaktiviert die Anmeldung vollständig |
| Prüfung geleakter Passwörter | optionale Have-I-Been-Pwned-k-Anonymitätsabfrage (`admin.reject_breached_passwords`); standardmäßig deaktiviert, scheitert offen bei Provider- und Cache-Fehlern |
| Zwei-Faktor-Authentifizierung | optionales TOTP (`admin.totp_secret`, RFC 6238, 30 s, 6 Ziffern), erzwungen wenn konfiguriert; das Geheimnis muss gültiges Base32 sein und auf ≥16 Bytes dekodieren, und jeder Zeitschritt ist über `php_shield_totp_counters` einmalig |
| Anmeldedrosselung | IP-Drosselung über den Rate-Limiter (`admin.login_limit` / `admin.login_window`, 5 Versuche pro 300 s) ist für die Admin-Anmeldung fail-closed; eine persistente serverseitige Sperre in `php_shield_admin_login_attempts` (5 Fehlschläge → 5 Min., übersteht Cookie-Verlust) plus die Sitzungssperre als zusätzliche Schutzschicht |
| Sitzung | ID wird bei der Anmeldung neu erzeugt, strenger Sitzungsmodus, Leerlauf-Timeout `admin.session_timeout` (1 Std.) |
| Cookie | `HttpOnly`, `SameSite=Strict` standardmäßig, `Secure` bei HTTPS |
| CSRF | jedes POST, einschließlich der Anmeldung, trägt ein sitzungsgebundenes Token, das nach jeder erfolgreichen Zustandsänderung rotiert |
| Audit-Log | Anmeldung erfolgreich/fehlgeschlagen, Abmeldung, Sperren und Entsperren werden als `admin_*`-Vorfälle mit der Client-IP aufgezeichnet und im Panel angezeigt |
| Datenbank-Zugangsdaten | `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` sind aus der Umgebung erforderlich; kein Rückfall auf `root` oder ein leeres Passwort |
| IP-Allowlist | `admin.allowed_ips`; leer ist deaktiviert und das Panel zeigt eine Warnung |
| Ausgabe | der Konfigurationsdump maskiert Zugangsdaten vor dem Rendern; der Vorfallkontext wird HTML-escaped |

Der maskierte Dump ist keine Erlaubnis, ein Geheimnis in die Konfigurationsdatei zu legen: Lesen Sie Schlüssel aus der
Umgebung und halten Sie die Admin-Datei außerhalb der Versionskontrolle (`.gitignore` schließt
`/public/admin/config.php` bereits aus).

## Aktivieren

```bash
php -r "echo password_hash(getenv('PHP_SHIELD_ADMIN_PASSWORD'), PASSWORD_DEFAULT), PHP_EOL;"
```

```php
$config['admin'] = [
    'enabled' => true,
    'username' => 'admin',
    'password_hash' => getenv('PHP_SHIELD_ADMIN_HASH'),
    'session_timeout' => 3600,
    'cookie_samesite' => 'Strict',
    'cookie_secure' => null,          // null = decide from $_SERVER['HTTPS']
    'login_limit' => 5,               // IP login attempts per window
    'login_window' => 300,            // seconds
    'totp_secret' => '',              // optional base32 TOTP secret
    'reject_breached_passwords' => false, // optional HIBP k-anonymity check on login
    'allowed_ips' => [],              // empty = no IP restriction (default, warning shown)
];
```

`public/admin/index.php` liest `DB_HOST`, `DB_USER`, `DB_PASS` und `DB_NAME` aus der Umgebung; es
verweigert den Start (HTTP 500), wenn eine davon fehlt oder leer ist. `config/production.php` liest
`PHP_SHIELD_ADMIN_HASH`, `PHP_SHIELD_ADMIN_TOTP_SECRET` und `PHP_SHIELD_ADMIN_ALLOWED_IPS`.
Eine optionale `PHP_SHIELD_CONFIG`-Überschreibung muss sich innerhalb des Projektstamms auflösen (oder innerhalb von
`PHP_SHIELD_CONFIG_DIR`); andernfalls protokolliert das Panel die Ablehnung und liefert 500. Wenn der Anmelde-Limiter
oder der persistente Auth-Store ausfällt, wird die Anmeldung mit 503 verweigert und protokolliert; Besucherverkehr behält
den separaten Fail-open-Vertrag.

## Zwei-Faktor-Authentifizierung

Setzen Sie `admin.totp_secret` auf das Base32-Geheimnis einer Authenticator-App (mindestens 16 dekodierte Bytes). Das
Anmeldeformular fragt dann nach einem 6-stelligen Code; ein falscher, fehlender oder wiederverwendeter Code lässt die Anmeldung scheitern und zählt
zur Sperre. Der höchste akzeptierte Zeitschritt wird pro Geheimnis gespeichert, sodass ein abgefangener Code im Toleranzfenster nicht
erneut verwendet werden kann, selbst aus einer frischen Sitzung; ein Code aus dem nächsten Fenster funktioniert.
Ein ungültiges Base32 oder ein zu kurzes Geheimnis löst bei der Konstruktion `ConfigurationException` aus. Lassen Sie den Schlüssel
leer, um 2FA zu deaktivieren.

## IP-Allowlist

Die Sperre ist **standardmäßig aus**: Ein leeres `admin.allowed_ips` lässt jeden das Anmeldeformular erreichen, das
noch den Passwort-Hash benötigt, und das Panel zeigt eine Warnung, solange die Liste leer ist. Füllen Sie die Liste
und das Panel antwortet jeder anderen Adresse mit `403` — bevor das Dashboard eine Datenbankverbindung öffnet.
Einträge werden sofort validiert; ein ungültiges CIDR löst `ConfigurationException` aus.

```php
'allowed_ips' => [
    '203.0.113.0/24',   // office network
    '198.51.100.7',     // jump host (/32)
    '2001:db8::/32',    // IPv6
],
```

- IPv4- und IPv6-CIDR werden beide akzeptiert; eine nackte Adresse bedeutet `/32`;
- ein einzelner String (`'203.0.113.0/24, 198.51.100.7'`) funktioniert ebenfalls, was umgebungsgesteuerter Konfiguration entgegenkommt;
- hinter einem Proxy fügen Sie den Proxy zu `trusted_proxies` hinzu — die Sperre löst die Client-Adresse nach denselben Regeln wie das Shield auf, und ein nicht vertrauenswürdiger `X-Forwarded-For` wird absichtlich ignoriert;
- ein unerreichbares Panel ist schlimmer als ein eingeschränktes: Behalten Sie den Notzugang (Webserver-Authentifizierung oder ein
  VPN) im Sinn, bevor Sie die Liste aktivieren, und prüfen Sie aus einem Netz, das *in* der Liste steht.

Kurzprüfung ohne Browser:

```php
$access = new Deynekin\PhpShield\Admin\AdminAccess($config);
$access->allows('203.0.113.9');   // true
```

Stellen Sie es nur über HTTPS bereit und beschränken Sie den Pfad auch auf Webserver-Ebene: eine IP-Allowlist, ein
VPN oder HTTP-Authentifizierung davor. Das Formular ist nur so stark wie das Passwort, und das Passwort ist das Einzige zwischen einem Angreifer und einer Schaltfläche „dauerhaft sperren".

## Betrieb

- **Nach einem Fehlalarm entsperren.** Finden Sie die Adresse in den aktiven Sperren, entsperren Sie sie und stimmen Sie dann die Regel ab, die ausgelöst hat (siehe [Erkennungsregeln](03-Detection-Rules.de.md)).
- **Dauerhafte Sperren sind für Prüfungen, nicht für Reflexe.** Prüfen Sie zuerst das Journal: Eine wiederholt auftretende Adresse
  mit vielen Funden geringer Schwere ist ein Scanner; ein einzelner Fund aus einem Kundennetz ist meist ein
  Fehlalarm.
- **Die Konfigurationsansicht ist ein Diagnosewerkzeug.** Wenn das Dashboard `mode = monitor` zeigt, obwohl Sie
  Blockieren erwartet haben, ist die eingesetzte Konfiguration nicht die, die Sie denken.

## Audit-Log

Admin-Aktionen schreiben Vorfälle `admin_login_success`, `admin_login_failed`, `admin_logout`, `admin_block` und
`admin_unblock` (mit `client_ip` im Kontext); die letzten 20 werden im Dashboard aufgelistet. Aufzeichnungen fehlgeschlagener Anmeldungen werden pro Adresse gedrosselt, sodass ein Brute-Force-Versuch das
Journal nicht fluten kann.

## Absichtlich nicht enthalten

- Mehrbenutzerkonten und Rollen — das Dashboard ist ein Einzeloperator-Werkzeug;
- Bearbeiten der Konfiguration im Browser — ein Webformular, das die Sicherheitskonfiguration umschreibt, ist eine
  Privilegieneskalationsfläche;
- Ausstellen von API-Tokens — integrieren Sie die State-API stattdessen in Ihr eigenes Admin.
