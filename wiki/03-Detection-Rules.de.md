# Erkennungsregeln
[English](03-Detection-Rules.md) · [Русский](03-Detection-Rules.ru.md) · **Deutsch** · [Español](03-Detection-Rules.es.md) · [中文](03-Detection-Rules.zh.md) · [हिन्दी](03-Detection-Rules.hi.md)

## Die vierzehn mitgelieferten Regeln

| Regel | Kategorie | Scores | Was sie erfasst |
|---|---|---|---|
| `sql_injection` | injection | 50 `UNION SELECT`, 80 `DROP TABLE`, 60 `SLEEP(`, 70 `WAITFOR`, 30 Tautologie, 25 Verschleierung | gestapelte Abfragen, zeitbasierte Probes, `' OR 1=1`, `/**/`- und `/*!50000*/`-Kommentare, `CHAR()`/`CONCAT()`/`0x`, `INFORMATION_SCHEMA`, `INTO OUTFILE` |
| `xss` | xss | 90 `<script`, 80 gefährliche Attribut-URI, 75 `data:text/html`, 60 Event-Handler, 65 `eval(` | Script-Injection, `on*=`-Handler, `javascript:`-/`data:`-URIs, `srcdoc`, `document.cookie` |
| `command_injection` | injection | 85 `system(`/Shell-Pipe an Shell, 75 Trennzeichen/`powershell -c`, 70 `$()`/Pfade, 60 Backtick-Befehl | Shell-Metazeichen, Zeilenumbrüche, `$()`, `${IFS}`, Pipes, Windows-Shells |
| `path_traversal` | path | 95 `/etc/shadow`, 90 `/etc/passwd`, 70 `../etc`/kodiert, 60 wiederholte `../` | Verzeichnisausbruch, sensible Datei-Probes, `....//`, kodierte Traversals, `.htaccess` |
| `file_inclusion` | inclusion | 90 `expect://`, 85 `php://filter`/`phar://`, 80 Remote-Include, 75 `php://input`/`zip://`, 70 weitere Wrapper | Wrapper-Missbrauch, RFI, `data://`, `glob://`, `file://` |
| `suspicious_header` | headers | 70 sqlmap/nikto/nmap/nuclei/ffuf, 60 masscan/zgrab/gobuster/wpscan | Scanner-User-Agents |
| `xxe` | injection | 75 `<!ENTITY`/`SYSTEM "file://…"`, 65 `<!DOCTYPE … [` | XML-External-Entity-Payloads |
| `ssti` | injection | 75 `__class__`/`__mro__`-Ketten, 65 Template-Kontextobjekte, 60 `{% include %}` | serverseitige Template-Injection |
| `nosql_injection` | injection | 55 JSON-Operator-Payloads, 45 `$ne`/`$where`/`$regex` | NoSQL/MongoDB-Operator-Injection |
| `deserialization` | injection | 80 PHP-serialisierte Objekte, 75 Java-Streams/Gadget-Klassen | unsichere Deserialisierung |
| `webshell` | webshell | 85 Webshell-Namen/`eval(base64_decode())`, 70 Superglobal-Ausführung | Webshell-/Backdoor-Payloads |
| `header_injection` | headers | 70 `%0d%0a` + Header-Name, 55 CRLF-Paare | HTTP-Header-Splitting |
| `ssrf` | ssrf | 75 Cloud-Metadata, 65 private-Netzwerk-URLs/-Protokolle | SSRF- und Metadata-Probes |
| `probe_path` | probe | 60 `/.env`/`/.git/`/Dumps, 50 Admin-Konsolen, 25 WordPress-Probes | Scanner-Pfad-Probing |

Werte werden im Rohzustand und nach bis zu drei Dekodierdurchläufen (URL-Dekodierung, `stripslashes`,
HTML-Entities und NUL-Entfernung) geprüft, sodass auch `%253Cscript%253E` und `&lt;script&gt;` erkannt werden. Parameternamen,
die rohe `REQUEST_URI`, der rohe Body/JSON (bis `max_body_scan_bytes`) und die in `scan_headers` gelisteten Header
werden ebenfalls geprüft, sodass ein Payload in `Referer`, `Cookie` oder einem JSON-API-Body ebenfalls
gesehen wird. Pro Regel und Feld wird ein Fund erfasst, sodass ein doppelt kodierter Payload seinen Score nicht aufblähen kann.

## Bewertungsmodell

- eine Regel liefert das erste passende Muster pro Wert mit seinem Score und seiner Beschreibung;
- Scores aus verschiedenen Regeln und verschiedenen Feldern werden summiert;
- pro Regel und Feld wird ein Fund erfasst, sodass doppeltes Kodieren eines Payloads den Score nicht verdoppelt;
- die Summe wird im `block`-Modus mit `block_threshold` (standardmäßig 50) und im `challenge`-Modus mit
  `challenge_threshold` (30) verglichen;
- alles ab `suspicious_threshold` (20) wird einmal pro 10 Minuten protokolliert und nie allein
  gesperrt; wiederholte Monitor-/Flag-Funde werden durch `incident_throttle_seconds` gedrosselt.

Payload-Regel-Scores summieren sich, und Regeln mit hoher Konfidenz können `block_threshold` allein überschreiten; ein einzelner
Fund führt nie zu einer dauerhaften Sperre. Dauerhafte Sperren bleiben eine Entscheidung des Operators. Siehe
[Zusätzliche Schutzmaßnahmen](16-Additional-Protections.de.md) für Ländersperrung, den signierten Feed und Scanner.

## Das Journal zur Abstimmung lesen

```sql
SELECT incident_type, severity, COUNT(*) AS hits
FROM php_shield_incidents
WHERE occurred_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
GROUP BY incident_type, severity
ORDER BY hits DESC;
```

Dann:

1. den Endpunkt finden, der die Unruhe erzeugt (`context` enthält den Endpunkt und das Feld);
2. den Regelscore für diese Regel senken oder sie deaktivieren: `rules.<name>.enabled = false`;
3. `block_threshold` niemals blind erhöhen — es versteckt echte Angriffe zusammen mit der Unruhe.

## Wissenswerte Fehlalarme

| Fall | Was passiert | Lösung |
|---|---|---|
| Eine Sicherheitsseite nimmt eine Missbrauchsmeldung mit `' UNION SELECT` an | `sql_injection` bewertet hoch, die Anfrage wird im `block`-Modus gesperrt | diesen Endpunkt im `monitor`-Modus betreiben oder die Regel dafür deaktivieren |
| Ein CMS-Editor sendet HTML mit `onclick=` | `xss` schlägt bei legitimen Inhalten an | `xss` für den authentifizierten Editor-Endpunkt deaktivieren, überall sonst beibehalten |
| Ein Dateimanager übergibt `../` in einem legitimen Pfad | `path_traversal` schlägt an | den Pfad vor dem Shield normalisieren oder einen kanonischen `whitelisted_paths`-Eintrag verwenden |
| Ein Monitoring-Roboter verwendet einen Scanner-ähnlichen User-Agent | `suspicious_header` schlägt an | die Adresse zu `trusted_ips` hinzufügen, statt die Regel aufzuweichen |

Die Abstimmung pro Endpunkt erfolgt durch Aufruf von `inspect()` mit einem anderen Endpunktnamen und einer Konfiguration,
die Regeln dafür deaktiviert, oder durch eigene Bewertung und Vergleich mit `block_threshold`.

## Eine eigene Regel schreiben

```php
use Deynekin\PhpShield\Detection\AbstractRule;

final class MyRule extends AbstractRule
{
    public function getName(): string { return 'my_rule'; }
    public function getCategory(): string { return 'custom'; }

    public function check(string $value, string $fieldName): array
    {
        return $this->match('/evil/i', $value, $fieldName, 45, 'Custom evil pattern');
    }
}
```

Registrieren Sie sie und aktivieren Sie sie dann:

```php
use Deynekin\PhpShield\Detection\RuleFactory;

RuleFactory::register('my_rule', MyRule::class);

$config['enabled_rules'][] = 'my_rule';
```

Anforderungen für einen Pull Request, der eine Regel hinzufügt:

1. eine neue Klasse in `src/Detection/`, die `AbstractRule` erweitert;
2. `getName()`, `getCategory()`, `check()` mit `$this->match(...)` implementiert;
3. Registrierung in `RuleFactory::RULE_MAP`, plus der Name in `enabled_rules` **nur wenn** die Regel
   standardmäßig sicher ist;
4. **positive und negative** Tests — eine Regel ohne Negativfall wird abgelehnt;
5. die Regeltabelle in `README.md` (alle sechs Sprachen) und auf dieser Seite aktualisiert.

Halten Sie die Muster konservativ. Ein Fehlalarm in einer Sicherheitsbibliothek ist ein Kundenausfall; ein falsch
negatives Ergebnis ist der Grund, aus dem die nächste Schicht existiert.
