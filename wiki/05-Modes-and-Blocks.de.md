# Modi und Sperrdauern
[English](05-Modes-and-Blocks.md) · [Русский](05-Modes-and-Blocks.ru.md) · **Deutsch** · [Español](05-Modes-and-Blocks.es.md) · [中文](05-Modes-and-Blocks.zh.md) · [हिन्दी](05-Modes-and-Blocks.hi.md)

## Die drei Modi

| Modus | Harter Fund | Verdächtiger Fund | Ratenlimit |
|---|---|---|---|
| `monitor` | protokolliert | einmal pro 10 Minuten protokolliert | protokolliert |
| `challenge` | `403 challenge_required`, keine Sperre | protokolliert | Sperre + `429` |
| `block` | Sperre für eine schweregradabhängige Lebensdauer + `403` | protokolliert | Sperre + `429` |

`monitor` ist absichtlich der Standard: Signaturerkennung muss pro Anwendung abgestimmt werden, und eine Firewall,
die im `block`-Modus startet, bringt Operatoren dazu, sie zu deaktivieren.

`challenge` lehnt die Anfrage ab, ohne sich die Adresse zu merken — nützlich, wenn dieselbe NAT-Adresse
viele legitime Benutzer bedient und Sie gar keine Sperre wollen.

## Sperrdauer

Dauer = `block_duration` × `severity_block_multipliers[severity]`:

| Schweregrad | Multiplikator | Standarddauer (`block_duration` = 3600) |
|---|---|---|
| `low` | 0.5 | 30 Minuten |
| `medium` | 1.0 | 1 Stunde |
| `high` | 4.0 | 4 Stunden |
| `critical` | 12.0 | 12 Stunden |

Der Schweregrad kommt vom Fund: Ein `critical`-Regelscore plus Reputation ergibt `critical`, ein einzelner
verdächtiger Header ergibt `low`. Ratenlimit-Sperren verwenden ihr eigenes kurzes Fenster,
`rate_limit_block_duration` (300 s), sodass ein Schwall von einer gemeinsam genutzten oder NAT-Adresse nicht ein ganzes Büro
für eine Stunde aussperren kann.

Ablaufzeiten werden von der Datenbank berechnet (`NOW()`, `DATE_ADD`), nie von PHP. Eine Zeitzonendifferenz
zwischen PHP und MySQL kann daher eine frische Sperre nicht sofort ablaufen lassen — dieser Fehler bestand in 1.x (ADR-009).

## Dauerhafte Sperren

Eine dauerhafte Sperre erfolgt nie automatisch. Sie ist eine Aktion des Operators:

```php
$state = $shield->middleware();
$state->blockPermanently('203.0.113.5', 'manual decision after review');
```

oder das Formular „dauerhaft sperren" im Dashboard. Alles andere läuft von selbst ab.

## Eskalation durch Fehlversuche

Wenn `recordFailedAttempt()` einen Zähler auf `max_failed_attempts` (25) bringt, wird die nächste Anfrage von
dieser Adresse einmalig gesperrt und der Zähler zurückgesetzt:

```php
// in your login handler, after a wrong password
$shield->middleware()->recordFailedAttempt($clientIp);
```

Dies ist der einzige Pfad, der ohne Erkennungsfund sperrt; er existiert, weil Credential Stuffing
völlig gültige HTTP-Anfragen erzeugt.

## Einen Modus für die Einführung wählen

| Phase | Modus | Worauf Sie achten |
|---|---|---|
| 1. Beobachten | `monitor` | `php_shield_incidents`: welche Regeln anschlagen, auf welchen Endpunkten |
| 2. Abstimmen | `monitor` | laute Regelscores senken, Regeln pro Endpunkt deaktivieren, `trusted_ips` erweitern |
| 3. Durchsetzen | `block` | die 403/429-Rate und ob Support-Tickets entstehen |
| 4. Reputation | `block` | `ip_reputation` aktiv, zuerst mit hohem `block_score`, dann gesenkt |

Rechnen Sie damit, die Schwellenwerte erneut anzusehen: Ein neues Feature, das reichhaltige Benutzereingaben annimmt, wird bald Funde
erzeugen, und das Journal wird es sagen, bevor ein Benutzer sich beschwert.
