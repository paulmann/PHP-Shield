# Reglas de detección
[English](03-Detection-Rules.md) · [Русский](03-Detection-Rules.ru.md) · [Deutsch](03-Detection-Rules.de.md) · **Español** · [中文](03-Detection-Rules.zh.md) · [हिन्दी](03-Detection-Rules.hi.md)

## Las catorce reglas incluidas

| Regla | Categoría | Puntuaciones | Qué detecta |
|---|---|---|---|
| `sql_injection` | inyección | 50 `UNION SELECT`, 80 `DROP TABLE`, 60 `SLEEP(`, 70 `WAITFOR`, 30 tautología, 25 ofuscación | consultas apiladas, sondas basadas en tiempo, `' OR 1=1`, comentarios `/**/` y `/*!50000*/`, `CHAR()`/`CONCAT()`/`0x`, `INFORMATION_SCHEMA`, `INTO OUTFILE` |
| `xss` | xss | 90 `<script`, 80 URI de atributo peligroso, 75 `data:text/html`, 60 manejador de eventos, 65 `eval(` | inyección de script, manejadores `on*=`, URIs `javascript:`/`data:`, `srcdoc`, `document.cookie` |
| `command_injection` | inyección | 85 `system(`/tubería de shell a shell, 75 separadores/`powershell -c`, 70 `$()`/rutas, 60 comando entre acentos graves | metacaracteres de shell, saltos de línea, `$()`, `${IFS}`, tuberías, shells de Windows |
| `path_traversal` | ruta | 95 `/etc/shadow`, 90 `/etc/passwd`, 70 `../etc`/codificado, 60 `../` repetidos | escape de directorio, sondas de archivos sensibles, `....//`, traversals codificados, `.htaccess` |
| `file_inclusion` | inclusión | 90 `expect://`, 85 `php://filter`/`phar://`, 80 inclusión remota, 75 `php://input`/`zip://`, 70 otros envoltorios | abuso de envoltorios, RFI, `data://`, `glob://`, `file://` |
| `suspicious_header` | encabezados | 70 sqlmap/nikto/nmap/nuclei/ffuf, 60 masscan/zgrab/gobuster/wpscan | User-Agents de escáneres |
| `xxe` | inyección | 75 `<!ENTITY`/`SYSTEM "file://…"`, 65 `<!DOCTYPE … [` | payloads de entidades externas XML |
| `ssti` | inyección | 75 cadenas `__class__`/`__mro__`, 65 objetos de contexto de plantilla, 60 `{% include %}` | inyección de plantillas del lado del servidor |
| `nosql_injection` | inyección | 55 payloads de operadores JSON, 45 `$ne`/`$where`/`$regex` | inyección de operadores NoSQL/MongoDB |
| `deserialization` | inyección | 80 objetos serializados PHP, 75 streams/clases gadget Java | deserialización insegura |
| `webshell` | webshell | 85 nombres de webshell/`eval(base64_decode())`, 70 ejecución de superglobales | payloads de webshell/backdoor |
| `header_injection` | encabezados | 70 `%0d%0a` + nombre de encabezado, 55 pares CRLF | división de encabezados HTTP |
| `ssrf` | ssrf | 75 metadatos cloud, 65 URLs/protocolos de red privada | SSRF y sondas de metadatos |
| `probe_path` | probe | 60 `/.env`/`/.git/`/dumps, 50 consolas de administración, 25 sondas de WordPress | sondeo de rutas por escáneres |

Los valores se prueban tal como se reciben y tras hasta tres pasadas de decodificación (decodificación URL, `stripslashes`,
entidades HTML y eliminación de NUL), de modo que `%253Cscript%253E` y `&lt;script&gt;` también se detectan. También se escanean los nombres
de parámetros, el `REQUEST_URI` sin procesar, el cuerpo/JSON sin procesar (hasta `max_body_scan_bytes`) y los encabezados listados
en `scan_headers`, por lo que un payload en `Referer`, `Cookie` o un cuerpo JSON de API sigue siendo
visto. Se registra un hallazgo por regla y campo, así que un payload codificado dos veces no puede inflar su puntuación.

## Modelo de puntuación

- una regla devuelve el primer patrón coincidente por valor, con su puntuación y descripción;
- las puntuaciones de reglas distintas y campos distintos se suman;
- se registra un hallazgo por regla por campo, así que codificar un payload dos veces no duplica la puntuación;
- la suma se compara con `block_threshold` (50 por defecto) en modo `block`, y con
  `challenge_threshold` (30) en modo `challenge`;
- todo lo que esté en o por encima de `suspicious_threshold` (20) se registra una vez cada 10 minutos y nunca se
  bloquea por sí solo; los hallazgos repetidos de monitor/flag se limitan con `incident_throttle_seconds`.

Las puntuaciones de las reglas de payload se suman, y las reglas de alta confianza pueden cruzar `block_threshold` por sí solas; un solo
hallazgo nunca causa un bloqueo permanente. Los bloqueos permanentes siguen siendo una decisión del operador. Véase
[Protecciones adicionales](16-Additional-Protections.es.md) para el bloqueo de países, el feed firmado y los escáneres.

## Leer la bitácora para ajustar

```sql
SELECT incident_type, severity, COUNT(*) AS hits
FROM php_shield_incidents
WHERE occurred_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
GROUP BY incident_type, severity
ORDER BY hits DESC;
```

Luego:

1. encuentre el endpoint que produce el ruido (`context` contiene el endpoint y el campo);
2. baje la puntuación de la regla para esa regla, o desactívela: `rules.<name>.enabled = false`;
3. nunca suba `block_threshold` a ciegas: oculta ataques reales junto con el ruido.

## Falsos positivos que conviene conocer

| Caso | Qué ocurre | Corrección |
|---|---|---|
| Un sitio de seguridad acepta un informe de abuso que contiene `' UNION SELECT` | `sql_injection` puntúa alto, la solicitud se bloquea en modo `block` | ejecute ese endpoint en modo `monitor`, o desactive la regla para él |
| Un editor de CMS publica HTML con `onclick=` | `xss` se dispara ante contenido legítimo | desactive `xss` para el endpoint del editor autenticado, manténgala en el resto |
| Un gestor de archivos pasa `../` en una ruta legítima | `path_traversal` se dispara | normalice la ruta antes del shield, o use una entrada canónica en `whitelisted_paths` |
| Un robot de monitorización usa un User-Agent parecido al de un escáner | `suspicious_header` se dispara | añada la dirección a `trusted_ips` en lugar de debilitar la regla |

El ajuste por endpoint se hace llamando a `inspect()` con un nombre de endpoint diferente y una configuración
que desactive reglas para él, o puntuando a su manera y comparando con `block_threshold`.

## Escribir una regla personalizada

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

Regístrela y luego actívela:

```php
use Deynekin\PhpShield\Detection\RuleFactory;

RuleFactory::register('my_rule', MyRule::class);

$config['enabled_rules'][] = 'my_rule';
```

Requisitos para una pull request que añade una regla:

1. una clase nueva en `src/Detection/` que extienda `AbstractRule`;
2. `getName()`, `getCategory()`, `check()` implementados con `$this->match(...)`;
3. registro en `RuleFactory::RULE_MAP`, más el nombre en `enabled_rules` **solo si** la regla es
   segura por defecto;
4. pruebas **positivas y negativas**: una regla sin caso negativo se rechaza;
5. la tabla de reglas actualizada en `README.md` (los seis idiomas) y en esta página.

Mantenga los patrones conservadores. Un falso positivo en una biblioteca de seguridad es una caída del cliente; un falso
negativo es aquello para lo que existe la siguiente capa.
