# Seguridad
[English](14-Security.md) · [Русский](14-Security.ru.md) · [Deutsch](14-Security.de.md) · **Español** · [中文](14-Security.zh.md) · [हिन्दी](14-Security.hi.md)

## Qué promete la biblioteca

- Las direcciones de confianza nunca se bloquean ni se contabilizan.
- Una sola detección nunca produce un bloqueo permanente.
- Los fallos de infraestructura (base de datos, Redis, API de reputación) nunca bloquean a un visitante en el camino de la
  solicitud; se registran. El inicio de sesión de admin es la excepción deliberada fail-closed: un limitador de inicio de sesión
  o almacén de bloqueo persistente no disponible deniega el inicio de sesión (HTTP 503) y se registra.
- Los secretos nunca se escriben en registros ni los renderiza el panel; el contexto de incidentes se redacta y
  las acciones de admin se registran como entradas `admin_*`.
- El inicio de sesión de admin está limitado por IP y por un contador de fallos del lado del servidor (más el bloqueo de sesión como
  defensa en profundidad), los tokens CSRF rotan tras los cambios de estado y la 2FA TOTP opcional se exige cuando
  está configurada; los pasos de tiempo TOTP aceptados son de un solo uso.

Estas son las invariantes contra las que probar un cambio. `ShieldTest`, `SecurityMiddlewareTest` y
`AdminDashboardTest` las codifican.

## Informar de una vulnerabilidad

No abra una incidencia pública. Use el informe privado de GitHub para este repositorio
(<https://github.com/paulmann/PHP-Shield/security/advisories/new>) e incluya:

- versión afectada, una reproducción (payload de solicitud o configuración), comportamiento observado y esperado,
  y si el problema es explotable de forma remota;
- una respuesta inicial llega en un plazo de tres días laborables.

Deje un plazo razonable para publicar una corrección antes de divulgar los detalles. El crédito se otorga en
`CHANGELOG.md` a menos que prefiera permanecer en el anonimato. Política completa:
[SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md).

## La revisión 2.0.0 en una tabla

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| F-01 | Alta | `X-Forwarded-For` se leía desde la izquierda: un cliente podía elegir su propia dirección y, si coincidía con `trusted_ips`, eludir todas las comprobaciones | Corregido |
| F-02 | Alta | panel: sin token CSRF en bloquear/desbloquear/cerrar sesión, sin limitación de inicio de sesión, id de sesión no regenerado, cookies sin `SameSite`/`HttpOnly` | Corregido |
| F-03 | Alta | el panel renderizaba toda la configuración, incluido el hash de contraseña y la contraseña de Redis | Corregido |
| F-04 | Media | `json_encode(..., JSON_THROW_ON_ERROR)` sobre contexto controlado por el atacante: un byte UTF-8 inválido lanzaba una excepción dentro del manejo de amenazas | Corregido |
| F-05 | Media | `mysqli_result` se usaba sin comprobar — `fetch_assoc()` sobre `false` era un error fatal | Corregido |
| F-06 | Media | `CREATE TABLE IF NOT EXISTS` se ejecutaba en cada solicitud (DDL en el constructor) | Corregido (`auto_migrate`, desactivado por defecto en producción) |
| F-07 | Media | los payloads codificados en porcentaje no se decodificaban antes de la coincidencia; `REQUEST_URI` nunca se analizaba | Corregido |
| F-08 | Media | el modo predeterminado era `block`; el `trusted_ips` predeterminado eximía todos los rangos privados | Corregido |
| F-09 | Media | un exceso de límite de tasa bloqueaba durante una hora, DoS autoinfligido detrás de NAT | Corregido (300 s) |
| F-10 | Media | un `mode` desconocido desactivaba silenciosamente el bloqueo; los tipos se convertían a ciegas | Corregido (`Support\Config` lanza) |
| F-11 | Baja | la expiración de bloques usaba el reloj de PHP pero se comparaba con el `NOW()` de MySQL — los bloqueos recién creados expiraban de inmediato | Corregido (reloj de la base de datos) |
| F-12 | Baja | sin validación de nombres/valores de encabezados en `SecurityHeaders` (división de respuestas) | Corregido |
| F-13 | Baja | recursión ilimitada en `PayloadRedactor` | Corregido |
| F-14 | Baja | el patrón de acentos graves coincidía con cualquier código inline en la prosa | Corregido |
| F-15 | Baja | `migrations/schema.sql` se desviaba del DDL en tiempo de ejecución | Corregido |
| F-16 | Baja | `src/Admin` estaba excluido de PHPStan — el archivo con más lógica era el menos comprobado | Corregido |
| F-17 | Info | `PHP_SELF` en un encabezado `Location`; `@new mysqli`, que lanza en lugar de devolver nada en PHP ≥ 8.1 | Corregido |

Los diecisiete están cerrados y cada defecto corregido tiene una prueba de regresión. La revisión completa, con la
tabla de verificación y las mediciones en vivo, está en
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md).

## La revisión 2.2.0 en una tabla

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| S-01 | Alta | Las reglas de firma se podían eludir con comentarios SQL, comentarios versionados, funciones basadas en tiempo, `CHAR()`/`CONCAT()`, manejadores `on*`, `data:`/`srcdoc`, traversal codificado y envoltorios de flujo | Corregido (reglas ampliadas + pruebas adversarias) |
| S-02 | Alta | El inicio de sesión de admin omitía la validación CSRF; el token CSRF no rotaba tras bloquear/desbloquear | Corregido |
| S-03 | Alta | Las credenciales de BD de admin recurrían a `root`/contraseña vacía | Corregido (todas las variables `DB_*` obligatorias) |
| S-04 | Alta | La limitación del inicio de sesión de admin era solo de sesión; sin registro de auditoría de admin; sin opción 2FA | Corregido (límite de tasa por IP, diario `admin_*`, TOTP opcional) |
| S-05 | Media | La codificación URL doble/triple y las entidades HTML eludían la detección; no se analizaban nombres de parámetros, cuerpo/JSON sin procesar ni encabezados adicionales | Corregido |
| S-06 | Media | `challenge_threshold` se ignoraba en modo `challenge` | Corregido |
| S-07 | Media | `trusted_proxies` aceptaba `0.0.0.0/0`/`::/0` y CIDR inválidos — suplantación total de IP de cliente si se configura mal | Corregido (`ConfigurationException`) |
| S-08 | Media | Los hallazgos de monitor/flag podían inundar el diario de incidentes | Corregido (`incident_throttle_seconds`, límites de array) |
| S-09 | Media | La cola de reputación podía crecer sin límite | Corregido (`ip_reputation.max_queue`) |
| S-10 | Media | `DatabaseRateLimiter` insertaba una fila por solicitud; leer y luego insertar no era atómico | Corregido (tabla de contadores atómicos de ventana fija) |
| S-11 | Media | La lista blanca del panel estaba desactivada por defecto sin advertencia | Corregido (aviso en el panel, preset de producción) |
| S-12 | Media | El panel de admin ejecutaba DDL independientemente de `auto_migrate`; sin preset de producción | Corregido |
| S-13 | Baja | Un bloqueo temporal con duración `0`/`null` se hacía permanente | Corregido |
| S-14 | Baja | `PayloadRedactor` pasaba por alto varias formas de claves sensibles | Corregido |
| S-15 | Baja | El encabezado `Location` de admin usaba `REQUEST_URI` sin sanear; sin modo de sesión estricto | Corregido |

Los quince están cerrados y cubiertos por pruebas de regresión.

## La auditoría externa 2.2.1 en una tabla

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| V-01 | Alta | Los saltos reenviados mal formados se omitían; los incidentes carecían de la dirección de par sin procesar | Corregido: recorrido estricto de derecha a izquierda con respaldo en `REMOTE_ADDR`; el contexto de incidente tiene `client_ip` y `remote_addr` |
| V-02 | Alta | El bloqueo por fuerza bruta de admin vivía en la sesión del atacante; el limitador fallaba en abierto | Corregido: bloqueo persistente `php_shield_admin_login_attempts`; limitador estricto fail-closed en el inicio de sesión de admin (503 + registro); se mantiene el bloqueo de sesión |
| V-03 | Alta | Los códigos TOTP repetidos se aceptaban durante la ventana de tolerancia | Corregido: seguimiento atómico del paso más alto por secreto en `php_shield_totp_counters` (respaldo de sesión); el mismo código se rechaza, el siguiente paso se acepta |
| V-04 | Media | La precedencia de `X-Real-IP` no estaba fijada / reglas de sobrescritura del proxy poco claras | Corregido: usar solo cuando XFF está ausente; pruebas y documentación fijan los casos sin proxy/XFF presente; sobrescribir `X-Real-IP` |
| V-05 | Media | `PHP_SHIELD_CONFIG` podía cargar cualquier archivo PHP | Corregido: `ConfigPath` exige `realpath()` dentro de la raíz del proyecto o de `PHP_SHIELD_CONFIG_DIR`; sobrescritura inválida rechazada/registrada |
| V-06 | Media | Un secreto TOTP inválido fallaba en silencio | Corregido: `ConfigurationException` a menos que sea base32 válido que decodifique a ≥16 bytes |
| V-07 | Media | Los candidatos de decodificación podían crecer sin un presupuesto de bytes | Corregido: presupuesto total de bytes de cuatro veces la entrada + límite de 24 pasos, sin rama duplicada/solo NUL |
| V-08 | Baja | El `findings` orientado al llamador exponía nombres de reglas | Corregido: `security_policy_violation` genérico por defecto; `expose_findings = true` restaura los nombres; el diario conserva los detalles |
| V-09 | Baja | Regex SQL con retroceso `CASE WHEN … THEN` | Corregido: brecha posesiva atemperada, sin retroceso; pruebas de cola larga y de coincidencia |
| V-10 | Baja | Los cuerpos de solicitud sobredimensionados se leían antes del truncado | Corregido: un `Content-Length` declarado por encima del límite de análisis omite `php://input` |
| V-11 | Baja | IPv6 con asignación IPv4 tenía una clave de almacenamiento diferente | Corregido: `inet_ntop(inet_pton())` canónico; `::ffff:1.2.3.4` → `1.2.3.4`; nota de migración en `migrations/schema.sql` |
| V-12 | Baja | Las ventanas fijas permitían ráfagas en el borde; el incremento/expiración de Redis no era atómico | Corregido: ventanas deslizantes ponderadas, cubos MySQL por ventana y actualización atómica de hash Lua en Redis |
| V-13 | Baja | El worker de reputación recurría a valores predeterminados root/contraseña vacía | Corregido: `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` explícitos y no vacíos; las variables faltantes salen con código 2 |
| V-14 | Info | `trusted_ips` aceptaba entradas no especificadas y `/0` | Corregido: validación temprana, `ConfigurationException` para inválido/no especificado/comodín |

Los catorce están cerrados con pruebas de regresión; la tabla completa y los comandos de verificación están en
[docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md).

## Añadidos de paridad Wordfence / iya.ru (3.0.0)

- **Detección:** ocho reglas nuevas (`xxe`, `ssti`, `nosql_injection`, `deserialization`,
  `webshell`, `header_injection`, `ssrf`, `probe_path`) cierran las brechas encontradas en las categorías del WAF de Wordfence
  y en `ThreatDetection`/el antiguo `HackDetection` de iya.ru.
- **Control de acceso:** `blocked_ranges` admite rangos IP exactos, CIDR, comodín y lineales;
  `whitelisted_paths` omite el análisis de las URL listadas explícitamente sin desactivar los límites de tasa,
  los bloqueos ni la reputación.
- **Verificación de rastreadores:** `Ip\CrawlerVerifier` comprueba los rastreadores de motores de búsqueda declarados con FCrDNS
  y almacena el resultado en caché; los User-Agent de rastreadores falsificados se registran o bloquean.
- **Refuerzo del inicio de sesión:** comprobación opcional de contraseñas filtradas en HIBP, `Support\PasswordPolicy`,
  `Support\PasswordHasher` (Argon2id), más la protección existente contra repetición TOTP y el bloqueo persistente.
- **Protección saliente:** `Ip\SsrfGuard` rechaza destinos privados/loopback/metadatos y lo aplica `CurlTransport`.
- **Análisis de malware:** `Scanner\MalwareScanner` y `tools/malware-scan.php` detectan firmas de webshell
  y ejecución ofuscada en árboles de aplicaciones sin modificar archivos.
- **Bloqueo de países GeoIP:** `GeoIp\CsvCountryResolver` con `geoip.blocked_countries` / `allowed_countries`; los países desconocidos fallan en abierto.
- **WebAuthn/passkeys:** `Support\WebAuthn` verifica el registro y las aserciones ES256/RS256 con comprobaciones de challenge, origen, RP ID y contador de firmas (las declaraciones de atestación no se validan intencionadamente).
- **Feed externo de reglas firmado:** `Detection\RuleFeed` verifica sobres Ed25519 de `rule_feed.cache_file` en el camino de la solicitud; `tools/rules-feed.php` realiza la actualización por red.
- **Tiempo de ejecución:** se requiere PHP 8.5.14+; PHPStan 2.2+ y la CI ejecutan PHP 8.5.14.

### Hallazgos de la auditoría 3.0.0

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| W-01 | Alta | `whitelisted_paths` podía coincidir con URI no canónicas, codificadas o con segmentos de punto (y las URI mal formadas volvían a `/`), omitiendo el análisis | Corregido: `PathMatcher::matchesRequestUri()` rechaza `%`, `..`, `//`, barra invertida, caracteres de control y URI que no están en forma de origen; se añadieron pruebas de regresión |
| W-02 | Media | `CurlTransport` validaba DNS en el momento de la comprobación y dejaba que cURL resolviera de nuevo (DNS rebinding), y respetaba proxies del entorno | Corregido: `SsrfGuard::resolveSafeUrl()` devuelve direcciones públicas comprobadas; `CurlTransport` las fija con `CURLOPT_RESOLVE`, desactiva proxies y exige HTTPS |
| W-03 | Media | Los nombres/valores de encabezados se concatenaban sin validación CRLF | Corregido: `CurlTransport` rechaza nombres de encabezado inválidos y valores CR/LF/NUL antes de enviar |
| W-04 | Baja | Las excepciones de caché de HIBP podían romper el inicio de sesión de admin en lugar de fallar en abierto | Corregido: `BreachedPasswordChecker` captura `Throwable` de caché y sigue devolviendo la respuesta del proveedor |
| W-05 | Baja | PHP 8.5 deprecó `curl_close()` y emitía una advertencia de deprecación | Corregido: se eliminó la llamada sin efecto |

Los cinco están cerrados con pruebas unitarias; los detalles están en `docs/security-review.md`.

### Hallazgos de la auditoría profunda 3.0.1

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| D-01 | Crítica | Las acciones POST `block`/`unblock` no autenticadas en el panel de admin pasaban la validación CSRF antes de la autenticación | Corregido: se requiere autenticación en `index.php` y en `AdminDashboard::blockIp()`/`unblockIp()` |
| D-02 | Alta | `REQUEST_URI` podía producir una redirección `Location` externa o con segmentos de punto | Corregido: `safeRedirectPath()` rechaza objetivos relativos a esquema, con barra invertida, de control, separador/punto codificado y `..` |
| D-03 | Alta | La regex de subcáscara de inyección de comandos podía retroceder cuadráticamente ante entrada manipulada | Corregido: cuantificadores acotados de subcáscara/acentos graves/`${IFS}`, prueba de regresión de temporización añadida |
| D-04 | Alta | Las comprobaciones GeoIP/rastreador se ejecutaban antes de los límites de tasa; las solicitudes GeoIP en modo block podían inundar el diario de incidentes | Corregido: los límites de tasa se ejecutan primero; las escrituras al diario se limitan en todos los modos |
| D-05 | Media | El modo `challenge` creaba bloqueos por hallazgos de mala reputación y User-Agent sospechoso | Corregido: ambos devuelven `403 challenge_required` sin bloquear |
| D-06 | Media | Recursión CBOR de WebAuthn, payloads sobredimensionados, flag UP ausente y claves RSA débiles | Corregido: límites de profundidad/tamaño, `UP+AT` obligatorio en el registro, RSA >= 2048 bits |
| D-07 | Media | Los bytes NUL omitían por completo el análisis de malware | Corregido: los bytes NUL se eliminan antes del análisis |
| D-08 | Media | Los accesores de configuración anidados devolvían silenciosamente valores predeterminados ante valores presentes de tipo incorrecto | Corregido: se lanza `ConfigurationException` para tipos incorrectos |
| D-09 | Media | Las excepciones de la caché/cola de reputación escapaban de `lookup()` al camino de la solicitud | Corregido: `lookup()` captura `Throwable`, registra y devuelve `null` |
| D-10 | Baja | Claves de tarjeta camelCase y evasiones con sufijo `...[truncated]` en `PayloadRedactor` | Corregido: tokens/subcadenas sensibles adicionales y nueva comprobación de longitud |
| D-11 | Media | Análisis CSV de GeoIP y reverificación del feed de reglas en cada solicitud | Corregido: cachés acotadas en proceso indexadas por ruta/mtime/tamaño; sodium comprobado en la construcción |
| D-12 | Baja | Un rango IPv6 exacto no canónico no coincidía con la dirección canónica | Corregido: los rangos exactos se canonicalizan |
| D-13 | Baja | `admin.allowed_ips` aceptaba direcciones comodín/no especificadas | Corregido: esas entradas lanzan `ConfigurationException` |

Los trece están cerrados con pruebas de regresión; la verificación se ejecutó en PHP 8.5.14 (296 pruebas, 816 aserciones,
PHPStan nivel máximo 0 errores, estándar de codificación limpio). Las declaraciones de atestación de WebAuthn siguen sin validarse intencionadamente,
como se documenta en el riesgo residual 15 de abajo.

## Riesgos residuales — léalos antes de desplegar

1. **La detección de firmas no es un WAF.** Los payloads ofuscados pero sintácticamente legales siguen pasando;
   2.2 amplió los patrones y la profundidad de decodificación, pero no convirtió la biblioteca en un analizador sintáctico. Primero van las
   consultas preparadas y la codificación de salida; esta biblioteca es la capa que nota el ruido.
2. **La reputación es orientativa.** Por debajo de `block_score` nada bloquea, por diseño — una entrada incorrecta en una
   base de datos de terceros no puede dejar fuera a un visitante.
3. **Fail-open es una contrapartida** (ADR-006). Durante una caída de la base de datos no se registra ningún bloqueo nuevo, así que un
   ataque que empiece durante la caída no se recuerda.
4. **AbuseIPDB.ru se verifica por contrato, no en vivo.** El host no respondió el 2026-11-07;
   el analizador, la URL, el encabezado `Key:` y el manejo de 401/422/429 están cubiertos por fixtures. Vuelva a ejecutar
   `tools/live-abuseipdb.php <ip> --provider=ru` cuando el servicio sea accesible.
5. **Un fallo de Redis devuelve «allowed» para el tráfico de visitantes.** Está documentado; el camino de inicio de sesión de admin usa
   la capacidad estricta y falla cerrado en su lugar.
6. **Ambos limitadores de tasa usan una aproximación ponderada de dos cubos** con una lectura posterior, no un
   registro exacto de marcas de tiempo por solicitud. Elimina la duplicación completa en el borde; use Redis para precisión atómica
   multiproceso.
7. **`scan_raw_body` lee `php://input` solo en SAPIs web** (o cuando el llamador pasa el cuerpo como el
   quinto argumento de `inspect()`); `max_body_scan_bytes` trunca los cuerpos largos.
8. **La 2FA TOTP y la lista blanca de IP son opcionales.** El panel advierte mientras `admin.allowed_ips` está
   vacío y aplica TOTP solo cuando `admin.totp_secret` está configurado; establezca ambos en producción.
9. **La autenticación de admin es fail-closed.** Si el limitador de tasa, el almacén de bloqueo de admin o el almacén de repetición TOTP
   no son accesibles, se deniega el inicio de sesión y se registra. Mantenga el esquema migrado y supervise el camino 503;
   el tráfico de visitantes conserva el contrato fail-open de ADR-006.
10. **La verificación de rastreadores realiza consultas DNS** cuando `crawler_verification.enabled` es true; manténgala
    desactivada a menos que necesite comprobaciones FCrDNS y dimensione `crawler_verification.cache_ttl` en consecuencia.
11. **`whitelisted_paths` desactiva el análisis de payload/encabezados para esas rutas.** Mantenga la lista mínima
    y nunca ponga en la lista blanca rutas que acepten entrada de usuario sin validación a nivel de aplicación.
12. **El escáner de malware se basa en firmas** (como las firmas locales de Wordfence, es una capa, no
    una garantía); revise los hallazgos manualmente antes de eliminar o reescribir archivos.
13. **El bloqueo de países GeoIP confía en la base de datos CSV local.** Mantenga el archivo actualizado, restringido y
    de solo lectura; un archivo ausente o desactualizado puede permitir o denegar países equivocados. Los países desconocidos fallan en abierto.
14. **El feed externo de reglas debe estar firmado.** Trate la clave privada Ed25519 como material de clave de producción;
    solo la clave pública pertenece a la configuración, y el archivo de caché no debe ser escribible por el usuario web.
15. **La atestación WebAuthn no se valida.** El registro debe requerir una acción de admin autenticada,
    las credenciales y los contadores de firmas deben almacenarse en el servidor, y el origen/RP ID debe coincidir con el sitio.
16. **El transporte con fijación SSRF es solo directo.** `CurlTransport` desactiva los proxies del entorno; los despliegues
    que requieran un proxy saliente deben proporcionar un `HttpTransportInterface` personalizado con comprobaciones equivalentes.

## Refuerzo de un despliegue

La [lista de verificación para producción](10-Production-Checklist.es.md) es la versión operativa de esta página. Los
tres puntos que más importan:

- mantenga `trusted_ips` y `trusted_proxies` mínimos, y verifique con un encabezado falsificado;
- mantenga las claves en el entorno, nunca en el árbol — y nunca en el archivo de configuración del panel;
- ponga el panel detrás del control de acceso del propio servidor web, no solo detrás de su contraseña.
