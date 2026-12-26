# Zusätzliche Schutzmaßnahmen
[English](16-Additional-Protections.md) · [Русский](16-Additional-Protections.ru.md) · **Deutsch** · [Español](16-Additional-Protections.es.md) · [中文](16-Additional-Protections.zh.md) · [हिन्दी](16-Additional-Protections.hi.md)

PHP 8.5.14+ ist erforderlich. Diese Schichten ergänzen die Request-Firewall und sind standardmäßig deaktiviert, sofern nicht anders angegeben.

## GeoIP-Ländersperre

`GeoIp\CsvCountryResolver` liest eine UTF-8-CSV mit `CIDR,ISO3166`-Zeilen (Header erlaubt; zum Beispiel ein normalisierter Export der MaxMind-GeoLite2-Country-Daten) und führt eine Binärsuche für IPv4 und IPv6 durch. Geparste Bereiche werden im Prozess nach Pfad, mtime und Größe gecached, sodass wiederholte `ShieldFactory::create()`-Aufrufe im selben Worker die Datenbank nicht erneut parsen.

```php
$config['geoip'] = [
    'enabled' => true,
    'database_path' => '/etc/php-shield/geoip.csv',
    'blocked_countries' => ['RU'],
    'allowed_countries' => [], // when non-empty, only these countries pass
];
```

`Shield::inspect()` prüft das aufgelöste Land nach aktiven Sperren und vor Crawler-/Fehlversuchsprüfungen. Im `monitor`-Modus wird das Ereignis einmal pro Fenster journalisiert; `challenge` liefert `403 challenge_required`; `block` liefert `403 country_blocked`. Unbekannte Adressen und Länder scheitern offen. Das CSV-Format ist bewusst einfach gehalten und enthält keinen Netzwerk-Lookup im Anforderungspfad.

## FCrDNS-Crawler-Verifikation

`crawler_verification.enabled` verifiziert angegebene Googlebot-, Bingbot-, YandexBot-, Baidu-, DuckDuckBot-, Applebot- und Social-Preview-Crawler-User-Agents per vorwärtsbestätigtem Reverse-DNS. Ergebnisse werden im Reputations-Cache für `crawler_verification.cache_ttl` Sekunden gespeichert. Standardmäßig deaktiviert, weil es DNS-Abfragen in den Anforderungspfad einfügt.

## Signierter externer Regel-Feed

`Detection\RuleFeed` konsumiert ein Ed25519-signiertes JSON-Envelope:

```json
{
  "payload": "base64url(JSON payload)",
  "signature": "base64url(Ed25519 signature over payload bytes)"
}
```

Die dekodierte Payload ist `{"rules":[{"name":"custom_rule","pattern":"/regex/i","category":"custom","score":80,"description":"..."}]}`. Namen, PCRE-Muster, Kategorien, Scores (1–100), Beschreibungen und `max_rules` werden validiert. Der Anforderungspfad liest und verifiziert nur `rule_feed.cache_file`; er führt nie Netzwerk-E/A durch. Aktualisieren Sie den Cache per Cron:

```bash
php tools/rules-feed.php
```

```php
$config['rule_feed'] = [
    'enabled' => true,
    'url' => 'https://rules.example/feed.json',
    'public_key' => getenv('PHP_SHIELD_RULE_FEED_PUBLIC_KEY'),
    'cache_file' => '/var/lib/php-shield/rules.json',
    'max_rules' => 200,
    'timeout' => 2,
];
```

Regelnamen, die mit eingebauten Regeln kollidieren, werden ignoriert. Ein fehlender oder ungültiger Cache protokolliert einen Fehler und lässt die eingebauten Regeln aktiv (fail open). Verifizierte Regeln werden im Prozess nach Pfad, mtime und Größe gecached; die `sodium`-Erweiterung ist erforderlich, wenn `rule_feed.enabled` true ist, und wird bei der Konstruktion geprüft.

## WebAuthn / Passkeys

`Support\WebAuthn` ist ein serverseitiger Verifier für ES256- und RS256-Passkeys. Er erstellt Erstellungs-/Authentifizierungsoptionen, verifiziert Registrierungs-Attestation-Objekte (Client-Daten, RP-ID-Hash, UP/AT-Flags, Credential-ID, COSE-Schlüssel) mit CBOR-Tiefen- und Payload-Größenlimits und verifiziert Assertions einschließlich Origin, Challenge, Signatur und Signaturzähler.

```php
use Deynekin\PhpShield\Support\WebAuthn;

$challenge = WebAuthn::base64UrlEncode(random_bytes(32));
$options = WebAuthn::authenticationOptions('admin.example.test', $challenge, $credentialIds);

$counter = WebAuthn::verifyAssertion(
    $response['clientDataJSON'],
    $response['authenticatorData'],
    $response['signature'],
    $storedPublicKey,
    $challenge,
    'https://admin.example.test',
    'admin.example.test',
    $storedCounter
);

if ($counter === null) {
    throw new RuntimeException('Passkey authentication failed');
}
```

Attestation Statements werden bei der Registrierung nicht validiert; speichern Sie Anmeldedaten nur nach einer authentifizierten Admin-Aktion. Lehnen Sie unbekannte Credential-IDs ab und aktualisieren Sie den gespeicherten Signaturzähler nach jeder erfolgreichen Assertion.

## SSRF-gepinnter ausgehender Transport

`Ip\SsrfGuard` validiert Schema (`http`/`https`), Ports (80/443), lehnt Zugangsdaten ab, löst Hostnamen auf und lehnt Loopback-, private, Link-Local-, Metadata-, Multicast- und reservierte IPv4/IPv6-Bereiche ab. `CurlTransport` löst das Ziel einmal auf und pinnt die geprüften öffentlichen Adressen mit `CURLOPT_RESOLVE`, deaktiviert Umgebungs-Proxys, verlangt HTTPS, deaktiviert Redirects, validiert Header-Namen/-Werte und aktiviert die TLS-Verifikation.

## Passwort-Helfer und Prüfung auf geleakte Passwörter

`Support\PasswordPolicy` erzwingt Länge, Zeichenklassen, Prüfungen gegen häufige Passwörter und Benutzernamen; `Support\PasswordHasher` bevorzugt Argon2id. `ThreatIntel\BreachedPasswordChecker` führt einen Have-I-Been-Pwned-k-Anonymitäts-Bereichslookup durch (nur das fünfstellige SHA-1-Präfix verlässt den Prozess). Die HIBP-Prüfung ist standardmäßig deaktiviert (`admin.reject_breached_passwords`) und scheitert bei Provider- oder Cache-Fehlern offen, während sie bei Verfügbarkeit weiterhin die Provider-Antwort zurückgibt.

## Malware-/Webshell-Scanner

`Scanner\MalwareScanner` scannt PHP-Familien-Dateien schreibgeschützt auf Webshell-Namen, verschleiertes `eval`, Superglobal-Ausführung, Upload-Schreibvorgänge und gefährliche `preg_replace /e`-Muster; Symlinks und Dateien über 2 MB werden übersprungen.

```bash
php tools/malware-scan.php /var/www/app
php tools/malware-scan.php /var/www/app --json --ext=php,phtml --exclude=vendor
```

Exit-Codes: `0` keine Funde, `1` Funde, `2` Aufruf- oder ungültiger Pfad. Es ist eine signaturbasierte Schicht, kein Ersatz für File Integrity Monitoring oder Incident Response.

## Kanonische `whitelisted_paths`

Whitelisted-Pfade überspringen Payload- und Header-Scanning nur bei exakten oder `*`-Wildcard-Treffern, während Ratenlimits, Sperren, GeoIP, Crawler-Verifikation und Reputation weiterhin laufen. Der Abgleich ist bewusst streng: kodierte (`%`), Dot-Segment- (`..`), Mehrfach-Slash-, Backslash-, Steuerzeichen- und nicht-origin-formige URIs werden nie auf die Whitelist genommen und weiter gescannt.
