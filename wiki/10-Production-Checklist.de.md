# Checkliste für den Produktivbetrieb
[English](10-Production-Checklist.md) · [Русский](10-Production-Checklist.ru.md) · **Deutsch** · [Español](10-Production-Checklist.es.md) · [中文](10-Production-Checklist.zh.md) · [हिन्दी](10-Production-Checklist.hi.md)

Eine Deployment-Checkliste in der Reihenfolge, die Überraschungen vermeidet. Jeder Punkt ist etwas, das bei einem
realen Deployment dieses Musters schon schiefgegangen ist.

## 1. Beobachten, bevor Sie durchsetzen

- [ ] `mode = monitor`
- [ ] `auto_migrate = true` für den ersten Lauf (oder spielen Sie `../migrations/schema.sql` selbst ein; `../config/production.php` setzt es auf `false`)
- [ ] das Dashboard zeigt Live-Statistiken
- [ ] `php_shield_incidents` füllt sich mit Typ, Schweregrad, Endpunkt und Feld

## 2. Gegen den eigenen Datenverkehr abstimmen

- [ ] eine Woche Vorfälle lesen; Regeln deaktivieren, die nur bei eigenen Content-Editoren auslösen
- [ ] `trusted_ips` auf die eigenen Netzwerke und das Monitoring setzen, nicht weiter
- [ ] `trusted_proxies` auf genau die Proxys vor PHP setzen
- [ ] die Client-Adresse mit einem gefälschten `X-Forwarded-For` prüfen (siehe
      [Reverse-Proxys](09-Reverse-Proxies.de.md))

## 3. Speicher härten

- [ ] `auto_migrate = false` — kein DDL im Anforderungspfad (`config/production.php` setzt das)
- [ ] `migrations/schema.sql` eingespielt (einschließlich `php_shield_admin_login_attempts`, `php_shield_totp_counters` und `php_shield_rate_counters`), Schema-Drift geprüft (`tools/db-selftest.php`)
- [ ] wenn Upgrade von 2.2.0: den V-11-Hinweis zu IPv4-gemapptem IPv6 in `migrations/schema.sql` geprüft
- [ ] der Datenbankbenutzer des Shields hat keine `DROP`-, `GRANT`- oder `FILE`-Berechtigung
- [ ] `DatabaseRateLimiter::prune()` und `cleanup()` sind geplant
- [ ] `tools/reputation-worker.php` läuft per Cron jede Minute, wenn `ip_reputation.enabled` true ist
  (Async-Modus); `--status` zeigt die Warteschlangengröße. Setzen Sie nicht leere `DB_HOST`, `DB_USER`, `DB_PASS` und
  `DB_NAME` explizit — der Worker hat keinen Rückfall auf localhost/root/leeres Passwort
- [ ] Die Reputationswarteschlange wird abgearbeitet: `SELECT COUNT(*) FROM php_shield_reputation_queue` bleibt klein;
  `ip_reputation.max_queue` begrenzt sie, wenn der Worker stoppt

## 4. Parallelität

- [ ] `rate_limiter = redis`, wenn mehr als ein PHP-Worker Anfragen annehmen kann
- [ ] Redis ist nicht aus dem Internet erreichbar
- [ ] ein Redis-Ausfall wurde getestet: Anfragen müssen weiterhin durchgehen (fail open) und protokolliert werden

## 5. Reputation

- [ ] `ip_reputation.enabled = true` mit hohem `block_score` (zum Beispiel 90) für die ersten Tage
- [ ] Schlüssel leben in der Umgebung (`ABUSEIPDB_API_KEY`, `ABUSEIPDB_RU_API_KEY`), nie im Baum
- [ ] `tools/live-abuseipdb.php` antwortet einmal, und das Kontingentfenster ist verstanden
- [ ] der zweite Provider ist als Rückfall konfiguriert

## 6. Dashboard

- [ ] `admin.password_hash` aus der Umgebung gesetzt; ein leerer Hash deaktiviert die Anmeldung
- [ ] `DB_HOST`, `DB_USER`, `DB_PASS` und `DB_NAME` in der Umgebung gesetzt — das Panel verweigert sonst den Start
- [ ] nur HTTPS, `cookie_secure` aus `$_SERVER['HTTPS']` aufgelöst (oder von `config/production.php` auf `true` gesetzt)
- [ ] `admin.allowed_ips` gefüllt (das Panel warnt, solange es leer ist)
- [ ] `admin.totp_secret` konfiguriert, wenn das Panel aus einem nicht vertrauenswürdigen Netz erreichbar ist; es muss gültiges Base32 sein und auf mindestens 16 Bytes dekodieren (ungültige Geheimnisse scheitern beim Start), und akzeptierte Codes sind einmalig
- [ ] eine eigene externe Konfiguration wird ausdrücklich über `PHP_SHIELD_CONFIG_DIR` erlaubt (`PHP_SHIELD_CONFIG` muss im Projekt oder in diesem Verzeichnis bleiben)
- [ ] das fail-closed-Verhalten von Admin-Anmelde-Limiter/Sperre prüfen (503 bei nicht verfügbarem Zustand) und den Besucherpfad fail-open halten
- [ ] optional `geoip` konfigurieren (lokale CIDR,ISO-CSV), `rule_feed` (Ed25519-Schlüssel + `tools/rules-feed.php`-Cron + `cache_file`) und einen schreibgeschützten Malware-Scan (`tools/malware-scan.php`)
- [ ] `admin.reject_breached_passwords` aus lassen, außer ausgehendes HTTPS zu `api.pwnedpasswords.com` ist erlaubt; es scheitert offen bei Fehlern
- [ ] bei Verwendung von `Support\WebAuthn` für Passkeys Anmeldedaten nur nach authentifizierten Admin-Aktionen speichern, Origin/RP-ID validieren und den Signaturzähler persistieren
- [ ] Pfad auf Webserver-Ebene beschränkt (Allowlist, VPN oder HTTP-Auth)
- [ ] kein Geheimnis in der Konfigurationsdatei des Dashboards (`/public/admin/config.php` ist git-ignoriert)
- [ ] das Admin-Audit-Log (`admin_*`-Vorfälle) nach der ersten Anmeldung prüfen

## 7. Header und Antwort

- [ ] `SecurityHeaders::send()` früh in der Anfrage aufgerufen
- [ ] der 403/429-Antwortkörper ist JSON oder HTML, wie es Ihre Clients erwarten — `inspect()` liefert Ihnen den
      Status, den Grund und eine Detailzeichenkette

## 8. Durchsetzen, dann beobachten

- [ ] auf `mode = block` wechseln
- [ ] einen Tag lang die 403/429-Rate beobachten; ein unerwarteter Spitzenwert ist ein Fehlalarm, kein Erfolg
- [ ] das Monitoring in die Alarmierung aufnehmen: Vorfallsrate, Sperranzahl, Fehler der Reputationsprovider
- [ ] den Rollback dokumentieren: ein Konfigurationsschlüssel zurück auf `monitor`

## Rollback

```php
$config['mode'] = 'monitor';   // stop blocking immediately, keep observing
```

Sonst ändert sich nichts: bereits erteilte Sperren bleiben bis zu ihrem Ablauf bestehen, und `unblockIp()` löscht sie, wenn
Sie das auch brauchen. Es gibt keine Migration, die rückgängig gemacht werden muss.
