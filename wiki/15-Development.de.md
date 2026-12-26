# Entwicklung
[English](15-Development.md) · [Русский](15-Development.ru.md) · **Deutsch** · [Español](15-Development.es.md) · [中文](15-Development.zh.md) · [हिन्दी](15-Development.hi.md)

## Lokale Einrichtung

```bash
git clone https://github.com/paulmann/PHP-Shield.git
cd PHP-Shield
composer install
composer test          # PHPUnit, no services required
composer phpstan       # level max
composer cs-check      # coding standard, dry run
composer cs-fix        # apply it
```

PHP 8.5.14+ ist erforderlich. Führen Sie die Testsuite vor einem Release auf PHP 8.5.14 aus.

## Die vier Gates

| Gate | Befehl | Was es beweist |
|---|---|---|
| Unit-Tests | `composer test` | 296 Tests, 816 Assertions, keine Datenbank |
| Statische Analyse | `composer phpstan` | Stufe max, null Fehler, `src` einschließlich `Admin` |
| Coding Standard | `composer cs-check` | ein Stil, keine Debatten |
| Syntax | `php -l` über jede Datei | nichts durch einen Merge kaputt |

CI (`.github/workflows/ci.yml`) führt die ersten drei auf PHP 8.5.14 aus, dazu
`composer validate --strict` und eine Syntaxprüfung jeder PHP-Datei. Die Malware-Scanner-CLI ist
`php tools/malware-scan.php <path>` (schreibgeschützt); der signierte Regel-Feed wird mit
`php tools/rules-feed.php` aktualisiert. Neue Tests decken GeoIP-CSV-Lookup (einschließlich Cache-Wiederverwendung
im Anforderungspfad), Verifikation/Caching des signierten Regel-Feeds, WebAuthn-ES256-Registrierungs-/Assertion-Grenzen, Kanonisierung von Whitelist-Pfaden, Härtung des ausgehenden Transports, Reihenfolge der Admin-Authentifizierung, Redirect-Bereinigung, ReDoS-Grenzen, strenge verschachtelte Konfigurationstypen, NUL-sicheres Malware-Scanning und IP-Bereichs-Kanonisierung ab.

## Integrationsprüfungen

Diese benötigen Dienste und werden bewusst ausgeführt, nicht bei jedem Commit:

```bash
# real MySQL: creates its own tables in the given database, never drops a database
MYSQL_PWD=... php -d extension=mysqli tools/db-selftest.php php_shield_test

# one live reputation lookup (costs quota, prints the raw answer and the parsed value)
ABUSEIPDB_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8
ABUSEIPDB_RU_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/db-selftest.php` deckt temporäre und dauerhafte Sperren, Schweregrad-Lebensdauern, Vorfälle, Zähler,
Bereinigung, den Ratenbegrenzer, den Reputations-Cache und das Tabellenset ab — 39 Prüfungen.

## Eine Regel, einen Provider oder einen Speicher hinzufügen

- **Regel:** eine Klasse, die `Detection\AbstractRule` erweitert, mit `getName()`, `getCategory()`, `check()`
  und `$this->match(...)`; in `RuleFactory::RULE_MAP` registrieren; positive **und** negative Tests;
  die Regeltabelle in `README.md` (sechs Sprachdateien) und
  [Erkennungsregeln](03-Detection-Rules.de.md) aktualisieren.
- **Provider:** `ThreatIntel\ReputationProviderInterface` (`name()`, `lookup()`), `IpReputation` oder
  `null`, `ThreatIntelException`, wenn er nicht antworten kann; in `ShieldFactory::buildProviders()` verdrahten;
  mit einem Fake-Transport testen, nie über das Netzwerk.
- **Speicher:** `Storage\BlockStoreInterface`; optionale Fähigkeiten sind separate Interfaces, damit ein minimaler
  Speicher klein bleibt. Ablaufzeiten in SQL berechnen, nie mit `date()`.

## Nicht verhandelbare Code-Regeln

1. Keinem Forwarded-Header vertrauen, den Sie nicht selbst angehängt haben (ADR-003).
2. Keine automatischen dauerhaften Sperren (ADR-002).
3. Infrastrukturfehler scheitern offen und werden protokolliert (ADR-006).
4. Die Datenbank besitzt die Uhr (ADR-009).
5. Die Konfiguration ist typisiert; Unsinn wirft `ConfigurationException` (F-10).
6. `Shield` entscheidet, `SecurityMiddleware` speichert (ADR-005).

## Dokumentationspipeline

Die Langform-Dokumentation liegt in `wiki/*.md` und wird im GitHub-Wiki veröffentlicht. Die README existiert in
sechs Sprachen und die Regeltabelle erscheint in allen.

```bash
ghagent wiki build --root .      # wiki/*.md → .ghagent/wiki with a sidebar and a footer
ghagent wiki verify --root .     # links, H1, fences, BOM/CRLF, orphan pages
ghagent wiki publish --root . --push --message "..."
ghagent doc --root .             # markdown lint over the repository
ghagent audit --root .           # repository hygiene score
```

`README.md` ist kanonisch; Übersetzungen folgen ihr. Eine Änderung am Schnellstart oder an der Regeltabelle betrifft
alle sechs Dateien.

## Release

1. `CHANGELOG.md`: Einträge aus `Unreleased` unter die neue Version mit dem heutigen Datum verschieben.
2. Die Version dort anheben, wo sie erscheint (Badges, `CITATION.cff`).
3. `composer test`, `composer phpstan`, `composer cs-check`, der Datenbank-Selbsttest.
4. Als Eigentümer committen, `vX.Y.Z` taggen, den Tag pushen.
5. Das GitHub-Release mit dem Abschnitt aus `CHANGELOG.md` als Text erstellen.

## Pull Requests

- Motivation und alle Überlegungen zu Fehlalarmen beschreiben.
- Eine Regel ohne negativen Test wird abgelehnt.
- `CHANGELOG.md` im selben Commit aktualisieren; `README.md` und das Wiki aktualisieren, wenn sich die öffentliche API oder
  Konfiguration ändert.
- Nie ein Geheimnis, eine echte Kundenadresse oder einen Produktionshostnamen committen.
