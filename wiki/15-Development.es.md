# Desarrollo
[English](15-Development.md) · [Русский](15-Development.ru.md) · [Deutsch](15-Development.de.md) · **Español** · [中文](15-Development.zh.md) · [हिन्दी](15-Development.hi.md)

## Configuración local

```bash
git clone https://github.com/paulmann/PHP-Shield.git
cd PHP-Shield
composer install
composer test          # PHPUnit, no services required
composer phpstan       # level max
composer cs-check      # coding standard, dry run
composer cs-fix        # apply it
```

Se requiere PHP 8.5.14+. Ejecute la suite en PHP 8.5.14 antes de una versión.

## Las cuatro puertas

| Puerta | Comando | Qué demuestra |
|---|---|---|
| Pruebas unitarias | `composer test` | 296 pruebas, 816 aserciones, sin base de datos |
| Análisis estático | `composer phpstan` | nivel máximo, cero errores, `src` incluido `Admin` |
| Estándar de codificación | `composer cs-check` | un estilo, sin debates |
| Sintaxis | `php -l` sobre cada archivo | nada roto por una fusión |

La CI (`.github/workflows/ci.yml`) ejecuta las tres primeras en PHP 8.5.14, además de
`composer validate --strict` y una comprobación de sintaxis de cada archivo PHP. La CLI del escáner de malware es
`php tools/malware-scan.php <path>` (solo lectura); el feed de reglas firmado se actualiza con
`php tools/rules-feed.php`. Las pruebas nuevas cubren la búsqueda GeoIP en CSV (incluida la reutilización de caché en el camino de solicitud), la verificación/almacenamiento en caché del feed de reglas firmado, los límites de registro/asunción ES256 de WebAuthn, la canonicalización de rutas en lista blanca, el refuerzo del transporte saliente, el orden de autenticación de admin, la sanitización de redirecciones, los límites ReDoS, los tipos estrictos de configuración anidada, el análisis de malware seguro ante NUL y la canonicalización de rangos IP.

## Comprobaciones de integración

Estas necesitan servicios y se ejecutan deliberadamente, no en cada commit:

```bash
# real MySQL: creates its own tables in the given database, never drops a database
MYSQL_PWD=... php -d extension=mysqli tools/db-selftest.php php_shield_test

# one live reputation lookup (costs quota, prints the raw answer and the parsed value)
ABUSEIPDB_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8
ABUSEIPDB_RU_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/db-selftest.php` cubre bloqueos temporales y permanentes, duraciones por severidad, incidentes, contadores,
limpieza, el limitador de tasa, la caché de reputación y el conjunto de tablas — 39 comprobaciones.

## Añadir una regla, un proveedor o un almacén

- **Regla:** una clase que extiende `Detection\AbstractRule` con `getName()`, `getCategory()`, `check()`
  usando `$this->match(...)`; regístrela en `RuleFactory::RULE_MAP`; pruebas positivas **y** negativas;
  actualice la tabla de reglas en `README.md` (seis archivos de idioma) y
  [Reglas de detección](03-Detection-Rules.es.md).
- **Proveedor:** `ThreatIntel\ReputationProviderInterface` (`name()`, `lookup()`), `IpReputation` o
  `null`, `ThreatIntelException` cuando no puede responder; conéctelo en `ShieldFactory::buildProviders()`;
  pruébelo con un transporte falso, nunca por la red.
- **Almacén:** `Storage\BlockStoreInterface`; las capacidades opcionales son interfaces separadas para que un almacén mínimo
  siga siendo pequeño. Calcule las expiraciones en SQL, nunca con `date()`.

## Reglas de código no negociables

1. Nunca confíe en un encabezado reenviado que usted no haya añadido (ADR-003).
2. Sin bloqueos permanentes automáticos (ADR-002).
3. Los fallos de infraestructura fallan en abierto y se registran (ADR-006).
4. La base de datos es dueña del reloj (ADR-009).
5. La configuración está tipada; los disparates lanzan `ConfigurationException` (F-10).
6. `Shield` decide, `SecurityMiddleware` almacena (ADR-005).

## Canalización de documentación

La documentación extensa vive en `wiki/*.md` y se publica en la wiki de GitHub. El README existe en
seis idiomas y la tabla de reglas aparece en todos ellos.

```bash
ghagent wiki build --root .      # wiki/*.md → .ghagent/wiki with a sidebar and a footer
ghagent wiki verify --root .     # links, H1, fences, BOM/CRLF, orphan pages
ghagent wiki publish --root . --push --message "..."
ghagent doc --root .             # markdown lint over the repository
ghagent audit --root .           # repository hygiene score
```

`README.md` es canónico; las traducciones lo siguen. Un cambio en el inicio rápido o en la tabla de reglas toca
los seis archivos.

## Lanzamiento

1. `CHANGELOG.md`: mueva las entradas de `Unreleased` bajo la nueva versión con la fecha de hoy.
2. Aumente la versión donde aparezca (insignias, `CITATION.cff`).
3. `composer test`, `composer phpstan`, `composer cs-check`, la autoprueba de base de datos.
4. Haga commit como propietario, etiqueta `vX.Y.Z`, empuje la etiqueta.
5. Cree la versión de GitHub con la sección de `CHANGELOG.md` como cuerpo.

## Solicitudes de cambios

- Describa la motivación y cualquier consideración sobre falsos positivos.
- Una regla sin prueba negativa se rechaza.
- Actualice `CHANGELOG.md` en el mismo commit; actualice `README.md` y la wiki cuando cambie la API pública o
  la configuración.
- Nunca haga commit de un secreto, una dirección real de cliente ni un nombre de host de producción.
