# Ratenbegrenzung
[English](07-Rate-Limiting.md) · [Русский](07-Rate-Limiting.ru.md) · **Deutsch** · [Español](07-Rate-Limiting.es.md) · [中文](07-Rate-Limiting.zh.md) · [हिन्दी](07-Rate-Limiting.hi.md)

Ein Ratenlimit beantwortet eine andere Frage als die Erkennung: nicht „ist dieser Payload feindlich?", sondern „verhält sich diese
Adresse wie eine Maschine?". Beide Limiter implementieren `RateLimiting\RateLimiterInterface`, sodass ein
vorhandener Limiter eingebunden werden kann.

## Standardwerte

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

Jedes Fenster wird pro Adresse **und** pro Endpunkt geprüft, sodass ein Projekt, das einen bestimmten Endpunktnamen
an `inspect()` übergibt, getrennte Budgets für `/login` und `/api/search` erhält.

## Die beiden Backends

| Backend | Mechanismus | Stärke | Schwäche |
|---|---|---|---|
| `DatabaseRateLimiter` | gewichtetes Zwei-Bucket-Sliding-Window auf `php_shield_rate_counters`: eine atomare `INSERT ... ON DUPLICATE KEY UPDATE`-Zeile pro Schlüssel und Fenster-Bucket; der vorherige Bucket wird mit der verbleibenden Zeit im aktuellen Fenster gewichtet | kein zusätzlicher Dienst, übersteht Neustarts, vermeidet den Burst an der Grenze fester Fenster; eine Zeile pro Schlüssel pro Fenster | der Lesevorgang nach dem Inkrement kann einer parallelen Anfrage hinterherhinken, und die Gewichtung ist eine Näherung, kein exaktes Zeitstempel-Log |
| `RedisRateLimiter` | ein atomares Lua-Skript aktualisiert einen Hash pro Limiter-Schlüssel (`w` Fensterstart, `c` aktuelle Treffer, `p` vorherige Treffer) samt TTL; der vorherige Bucket wird durch `SlidingWindowCounter` gewichtet | atomar, schnell, dieselbe Sliding-Window-Semantik wie MySQL, alte Schlüssel im String-Format werden sicher verworfen | ein zusätzlicher Dienst; Frontend-Fehler scheitern weiterhin offen, wenn Redis nicht erreichbar ist |

Wählen Sie den Datenbank-Limiter für geringen und mittleren Datenverkehr und einen einzelnen Web-Knoten. Wechseln Sie zu Redis, sobald
zwei PHP-Worker gleichzeitig Anfragen annehmen können und Präzision zählt — das sind die meisten
Produktionsseiten. Die Datenbankzähler werden per Hash geschlüsselt, wenn ein Schlüssel 191 Bytes überschreitet, und es wird eine Zeile
pro Schlüssel pro Fenster-Bucket gehalten statt einer Zeile pro Anfrage. An einer Fenstergrenze wird der Zählerstand des vorherigen
Buckets mit dem verbleibenden Bruchteil des Fensters gewichtet, sodass ein Aufrufer nicht durch Überschreiten der Grenze ein zweites
volles Kontingent erhält.

```php
$config['rate_limiter'] = 'redis';
$config['redis'] = ['host' => '127.0.0.1', 'port' => 6379, 'prefix' => 'phpshield:rl:'];
```

## Was ein gebrochenes Limit bewirkt

- `block`-Modus: die Adresse wird für `rate_limit_block_duration` (300 s) gesperrt und die Anfrage erhält
  `429 rate_limited`;
- `challenge`-Modus: dieselbe Sperre und `429`;
- `monitor`-Modus: das Ereignis wird protokolliert, die Anfrage läuft weiter.

Das kurze Fenster ist beabsichtigt. Eine gemeinsame Adresse hinter Carrier-Grade-NAT kann einen legitimen
Schwall erzeugen; ein Büro für eine Stunde auszusperren, weil ein Telefon es erneut versucht hat, ist ein schlimmerer Fehler als den
Schwall durchzulassen.

## Wartung

Der Datenbank-Limiter hinterlässt Zeilen. Bereinigen Sie sie planmäßig:

```php
$limiter->prune();
```

oder in SQL:

```sql
DELETE FROM php_shield_rate_counters WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
```

Der Redis-Limiter braucht keine Wartung: Einträge laufen von selbst ab.

## Besucher fail-open, Admin-Anmeldung fail-closed

`allow()` ist der Vertrag gegenüber Besuchern: Bei einem Speicherfehler protokollieren die eingebauten Limiter das Problem
und geben true zurück. `allowStrict()` (aus `StrictRateLimiterInterface`) lässt den Backend-Fehler durchtreten;
`AdminDashboard` verwendet es für die Anmeldedrosselung, protokolliert den Ausfall und verweigert die Anmeldung, und
`public/admin/index.php` antwortet mit 503. Eigene Limiter, die nur `RateLimiterInterface` implementieren,
funktionieren weiterhin; eine Ausnahme aus `allow()` wird ebenfalls abgefangen und im Admin-Pfad als fail-closed behandelt.

## Hinweise zur Abstimmung

| Symptom | Wahrscheinliche Ursache | Was zu ändern ist |
|---|---|---|
| Legitime Seiten erhalten `429` | das Minutenlimit liegt unter der Anzahl der eigenen Asset-/Unteranfragen der Seite | `minute.limit` erhöhen oder statische Routen von `inspect()` ausschließen |
| Ein einzelner Client flutet und der Zähler bewegt sich kaum | die Adresse ist ein Proxy für viele Benutzer | den Proxy in `trusted_proxies` eintragen, sodass die Client-Adresse verwendet wird |
| Das Limit greift nie | `rate_limiter` ist `database` und die Tabelle fehlt (`auto_migrate` aus, Schema nicht eingespielt) | `../migrations/schema.sql` einspielen |
| Zähler werden beim Deployment zurückgesetzt | das Redis-Präfix hat sich geändert oder Redis wurde geleert | `redis.prefix` stabil halten |
