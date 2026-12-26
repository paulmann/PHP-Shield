# Fehlerbehebung
[English](11-Troubleshooting.md) · [Русский](11-Troubleshooting.ru.md) · **Deutsch** · [Español](11-Troubleshooting.es.md) · [中文](11-Troubleshooting.zh.md) · [हिन्दी](11-Troubleshooting.hi.md)

Beginnen Sie mit dem Entscheidungsarray. Es nennt die Schicht, die die Anfrage abgelehnt hat, sodass die meisten Zeilen unten aus
`reason` und `findings` abgelesen werden.

| Symptom | Ursache | Lösung |
|---|---|---|
| Alles wird erlaubt | `mode = monitor` | nach der Abstimmung auf `block` wechseln |
| `ConfigurationException: Unknown mode` | Tippfehler wie `blocks` | `monitor`, `challenge` oder `block` verwenden |
| `ConfigurationException` zu einem Regelnamen | `enabled_rules` listet eine Regel, die nicht registriert ist | Namen entfernen oder die Regel zuerst registrieren |
| Sperren verschwinden sofort | PHP- und MySQL-Uhren weichen voneinander ab | bereits behandelt: Ablaufzeiten nutzen die Datenbankuhr; `auto_migrate` prüfen und dass das Schema passt |
| `403` für einen legitimen Client hinter einem Proxy | `trusted_proxies` ist leer, daher wird die Proxy-Adresse als Client verwendet | Proxy-Netz hinzufügen, siehe [Reverse-Proxys](09-Reverse-Proxies.de.md) |
| Ein Client umgeht alles | ein gefälschtes `X-Forwarded-For` passt zu einem `trusted_ips`-Eintrag | `trusted_ips` eng halten; mit `curl -H 'X-Forwarded-For: 127.0.0.1'` prüfen |
| Reputation blockiert nie | deaktiviert, kein Schlüssel, Score unter `block_score` oder `monitor`-Modus | [IP-Reputation](04-IP-Reputation.de.md) lesen — die Checkliste dort ist geordnet |
| Reputation funktioniert nach einem Ausfall nicht mehr | Circuit Breaker ist offen | `circuit_breaker.cooldown` Sekunden warten |
| Ratenlimit greift nie | `rate_limiter = database` und die Tabelle fehlt | `../migrations/schema.sql` einspielen oder `auto_migrate` aktivieren |
| Legitime Schwälle erhalten `429` | Shared-/NAT-Adresse oder das Minutenlimit liegt unter den eigenen Unteranfragen der Seite | `minute.limit` erhöhen oder statische Routen ausschließen |
| Alte Tabellen haben kein `severity` | Upgrade von 1.x | `auto_migrate` fügt die Spalte hinzu, oder `ALTER` aus `schema.sql` ausführen |
| Fataler Fehler `fetch_assoc() on bool` | behoben in 2.0.0 (F-05) | aktualisieren |
| `JsonException` bei der Behandlung einer Bedrohung | behoben in 2.0.0 (F-04): ungültiges UTF-8 wird ersetzt | aktualisieren |
| Dashboard-Anmeldung tut nichts | `admin.password_hash` ist leer — das deaktiviert die Anmeldung absichtlich | einen Hash erzeugen und setzen |
| Dashboard zeigt die falsche Konfiguration | eine andere Konfigurationsdatei ist im Einsatz | `inspect()` und das Dashboard müssen dasselbe Array verwenden |

## „Es hat eine legitime Anfrage blockiert"

1. Den Vorfall finden: Regel, Score, Feld, Endpunkt, Adresse.
2. Im `monitor`-Modus mit demselben Payload reproduzieren.
3. Entscheiden: Regelscore senken, die Regel für diesen Endpunkt deaktivieren oder die Adresse freigeben.
4. `block_threshold` nicht erhöhen, um einen Endpunkt zu reparieren — es versteckt echte Angriffe überall.
5. Den Entsperrpfad prüfen: Die Adresse bleibt für ihre schweregradabhängige Lebensdauer gesperrt, also entsperren Sie sie
   ausdrücklich mit `unblockIp()` oder dem Dashboard.

## „Im `block`-Modus wird nichts blockiert"

| Prüfung | Vorgehen |
|---|---|
| Wird das Shield überhaupt aufgerufen? | `$decision['reason']` für eine Anfrage protokollieren, die eine Regel auslösen sollte |
| Ist die Adresse vertrauenswürdig? | sie würde vor jeder Prüfung `allowed` zurückgeben; `trusted_ips` und die aufgelöste Client-IP ansehen |
| Liegt der Score über dem Schwellenwert? | ein einzelner Regeltreffer ist oft 30–50; ein einzelner Fund sollte absichtlich nicht sperren |
| Ist die Regel aktiviert? | `enabled_rules` und `rules.<name>.enabled` |
| Wird der Payload überhaupt geprüft? | `enable_content_scanning`, `scan_request_uri` und die Feldnamen, die Sie übergeben |

## „Es ist langsam"

Die Reputation ist die einzige Schicht, die mit dem Netzwerk spricht: 2 s Timeout standardmäßig, ein geteilter Cache, ein
Circuit Breaker und ein Kontingentfenster davor. Wenn der Anforderungspfad langsam ist, prüfen Sie in dieser Reihenfolge:

1. `cache_ttl` — ein kurzes TTL bedeutet eine Abfrage pro Anfrage;
2. Provider-Latenz und Timeouts im Journal;
3. der Datenbank-Limiter unter Parallelität — zu Redis wechseln;
4. `auto_migrate` versehentlich `true` in der Produktion (DDL bei jeder Anfrage, F-06).

## Diagnose ohne Dashboard

```php
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
error_log(json_encode($decision));

$stats = $shield->middleware()->stats();
$recent = $shield->middleware()->recentIncidents(20);
```

## Weiterhin hängengeblieben

Eröffnen Sie ein Issue mit dem Entscheidungsarray, der minimalen Konfiguration und den PHP-/Erweiterungsversionen — siehe
[SUPPORT.md](https://github.com/paulmann/PHP-Shield/blob/main/SUPPORT.md). Für eine Schwachstelle nutzen Sie den
privaten Weg in [SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md), nie ein öffentliches Issue.
