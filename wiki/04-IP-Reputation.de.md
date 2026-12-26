# IP-Reputation: AbuseIPDB.com und AbuseIPDB.ru
[English](04-IP-Reputation.md) · [Русский](04-IP-Reputation.ru.md) · **Deutsch** · [Español](04-IP-Reputation.es.md) · [中文](04-IP-Reputation.zh.md) · [हिन्दी](04-IP-Reputation.hi.md)

Beide Dienste sprechen denselben API-v2-Vertrag — `/check`, der `Key:`-Header, dieselben Envelopes — daher
liefert die Bibliothek einen Client, `ThreatIntel\AbuseIpDbProvider`, parametrisiert durch die Basis-URL, und
`ReputationChecker` versucht die konfigurierten Provider der Reihe nach.

## Standardmäßig asynchron

Die Reputationsebene liegt nie im Anforderungspfad. `Shield::inspect()` liest den Cache und schreibt bei einem
Miss eine Zeile in `php_shield_reputation_queue`; die Antwort wird von einem Worker abgerufen, der per Cron läuft.
Wechseln Sie nur bei Endpunkten mit geringem Verkehr, bei Tests und CLI-Werkzeugen zu `'mode' => 'sync'`.

| Modus | Anforderungspfad | Wann das Urteil greift |
|---|---|---|
| `async` (Standard) | Cache-Lesevorgang + höchstens ein `INSERT` | ab der nächsten Anfrage, nachdem der Worker die Antwort gespeichert hat |
| `sync` | ein HTTP-Aufruf, begrenzt durch `timeout` | sofort |

```bash
# every minute
* * * * * php /path/to/PHP-Shield/tools/reputation-worker.php >> /var/log/php-shield-reputation.log 2>&1

php tools/reputation-worker.php --status       # queue size, providers, mode
php tools/reputation-worker.php --ip=8.8.8.8   # one address now (debugging)
```

Der Worker gibt eine Zeile aus, geeignet für ein Log:

```
processed=2 fetched=2 empty=0 failed=0 skipped=0 queued=0
```

Konsequenzen, die man kennen sollte:

- der erste Besuch einer neuen Adresse wird nie verzögert und nie *wegen* AbuseIPDB blockiert — der
  Score wird bei einer folgenden Anfrage bestätigt oder gelöscht;
- `per_run` begrenzt die Aufrufe pro Worker-Lauf, sodass das Tageskontingent schrittweise verbraucht wird;
- eine fehlgeschlagene Abfrage bleibt mit `retry_after`-Backoff in der Warteschlange, statt verworfen zu werden;
- läuft der Worker nicht, geht nichts kaputt: Das Shield arbeitet mit den lokalen Regeln weiter und die
  Warteschlange wächst bis `max_queue` (standardmäßig 10 000) — weitere Adressen werden verworfen, statt sie
  unbegrenzt wachsen zu lassen.

## Konfiguration

```php
$config['ip_reputation'] = [
    'enabled' => true,
    'mode' => 'async', // async (default) | sync
    'block_score' => 75,
    'flag_score' => 25,
    'cache_ttl' => 86400,
    'max_age_days' => 90,
    'timeout' => 2,        // sync mode only
    'queue_batch' => 50,   // addresses claimed per worker run
    'per_run' => 100,      // lookups per worker run (quota guard)
    'max_queue' => 10000,  // hard cap on the waiting queue; 0 = unlimited
    'retry_after' => 300,  // retry delay after a failed lookup
    'circuit_breaker' => ['failures' => 5, 'cooldown' => 120],
    'providers' => [
        ['name' => 'abuseipdb.com', 'base_url' => 'https://api.abuseipdb.com/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_API_KEY'],
        ['name' => 'abuseipdb.ru',  'base_url' => 'https://abuseipdb.ru/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_RU_API_KEY'],
    ],
];
```

`api_key` bleibt `null`; der Schlüssel wird aus der durch `api_key_env` benannten Umgebungsvariable gelesen. Committen Sie
niemals einen Schlüssel und legen Sie keinen in die Dashboard-Konfigurationsdatei.

## Wie ein Score zu einer Entscheidung wird

| `abuseConfidenceScore` | Ergebnis |
|---|---|
| `>= block_score` und nicht freigegeben | Vorfall + Sperre (Schweregrad `high`, `critical` ab 90) + `403 ip_reputation` |
| `>= flag_score` | ein `ip_reputation_flag`-Vorfall pro 10 Minuten, Anfrage erlaubt |
| unter `flag_score` | ignoriert |
| `isWhitelisted = true` | immer ignoriert |

Im `monitor`-Modus wird ein hoher Score protokolliert und die Anfrage läuft weiter.

## Betriebliche Garantien

- **Cache zuerst.** Ein Treffer kostet kein Netzwerk und wird über `php_shield_ip_reputation` geteilt.
- **Der Anforderungspfad ruft im `async`-Modus nie die API auf**: Er stellt die Adresse in die Warteschlange und geht weiter.
- **Backoff bei Fehlern.** Eine Abfrage, die nicht beantwortet werden konnte, bleibt mit `retry_after`
  Sekunden in der Warteschlange, sodass ein Ausfall den Worker nicht drehen oder das Kontingent nicht verbrennen kann.
- **Private Adressen werden nie abgefragt.** Loopback-, RFC-1918-, CGNAT- und Link-Local-Bereiche werden
  übersprungen: Eine lokale Adresse hat keine öffentliche Reputation.
- **Provider-Rückfall.** Ein fehlerhafter Provider gibt die Frage an den nächsten weiter; die Antwort hält
  in `findings` als `ip_reputation:<provider>` fest, welcher Provider sie geliefert hat.
- **Kontingentdisziplin.** Ein `429` öffnet ein Fenster aus `Retry-After` oder `X-RateLimit-Reset`, und
  nichts wird im Prozess erneut versucht: Jede folgende Abfrage wartet, statt das verbleibende Kontingent zu verbrennen.
- **Circuit Breaker.** Nach `circuit_breaker.failures` aufeinanderfolgenden Fehlern wird ein Provider für
  `cooldown` Sekunden übersprungen und dann erneut versucht.
- **Warteschlangenlimit.** `max_queue` begrenzt die wartende Warteschlange, sodass rotierende Quelladressen die
  Tabelle zwischen Worker-Läufen nicht unbegrenzt wachsen lassen.
- **Fail open.** Ein Timeout, ein 5xx oder ein abgelehnter Schlüssel blockiert nie einen Besucher — das Shield arbeitet mit
  lokalen Regeln weiter und protokolliert den Ausfall.

## Die Integration testen

```bash
export ABUSEIPDB_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8

export ABUSEIPDB_RU_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/live-abuseipdb.php` gibt die rohe Antwort, das geparste `IpReputation` und aus, ob die konfigurierten
Schwellenwerte blockieren würden. Es stellt genau eine Anfrage: Kontingent ist nicht kostenlos.

## Wenn Reputation „nicht blockiert"

Diese Liste der Reihe nach durchgehen — jeder Punkt wurde im Feld beobachtet:

1. `ip_reputation.enabled` ist `false`;
2. `mode` ist `monitor` (Reputation wird protokolliert, nie gesperrt);
3. der Schlüssel fehlt, ist leer oder wurde abgelehnt — das Journal zeigt einen Provider-Fehler;
4. der Score liegt unter `block_score` — `flag_score` protokolliert nur;
5. die Adresse ist beim Provider freigegeben (`isWhitelisted = true`);
6. der Circuit Breaker ist nach einem Ausfall offen — warten Sie auf `cooldown`;
7. die Adresse ist privat oder reserviert, wurde also nie abgefragt.

## Kostenkontrolle

| Stellschraube | Wirkung |
|---|---|
| `cache_ttl` | 86 400 s bedeuten eine Abfrage pro Adresse pro Tag |
| `block_score` / `flag_score` | ein höherer `flag_score` bedeutet weniger Journal-Einträge, dieselbe Anzahl Abfragen |
| `max_age_days` | größere Fenster liefern mehr Verlauf, nicht mehr Anfragen |
| `timeout` | 2 s reichen; ein längerer Timeout verlangsamt nur den Anforderungspfad, wenn der Provider nicht verfügbar ist |

AbuseIPDB-Kontingente gelten pro Konto; ein Cache pro Adresse ist der einzige echte Schutz, und er ist
standardmäßig aktiv.
