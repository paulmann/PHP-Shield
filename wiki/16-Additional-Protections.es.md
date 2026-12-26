# Protecciones adicionales
[English](16-Additional-Protections.md) · [Русский](16-Additional-Protections.ru.md) · [Deutsch](16-Additional-Protections.de.md) · **Español** · [中文](16-Additional-Protections.zh.md) · [हिन्दी](16-Additional-Protections.hi.md)

Se requiere PHP 8.5.14+. Estas capas complementan el firewall de solicitudes y están desactivadas por defecto salvo que se indique lo contrario.

## Bloqueo de países GeoIP

`GeoIp\CsvCountryResolver` lee un CSV UTF-8 de filas `CIDR,ISO3166` (se permite cabecera; por ejemplo, una exportación normalizada de datos MaxMind GeoLite2 Country) y realiza una búsqueda binaria para IPv4 e IPv6. Los rangos analizados se almacenan en caché en proceso por ruta, mtime y tamaño, de modo que las llamadas repetidas a `ShieldFactory::create()` en el mismo worker no vuelven a analizar la base de datos.

```php
$config['geoip'] = [
    'enabled' => true,
    'database_path' => '/etc/php-shield/geoip.csv',
    'blocked_countries' => ['RU'],
    'allowed_countries' => [], // when non-empty, only these countries pass
];
```

`Shield::inspect()` comprueba el país resuelto después de los bloqueos activos y antes de las comprobaciones de rastreador/intentos fallidos. En modo `monitor` el evento se registra una vez por ventana; `challenge` devuelve `403 challenge_required`; `block` devuelve `403 country_blocked`. Las direcciones y países desconocidos fallan en abierto. El formato CSV es deliberadamente simple y no tiene búsquedas de red en el camino de la solicitud.

## Verificación de rastreadores por FCrDNS

`crawler_verification.enabled` verifica los User-Agent declarados de Googlebot, Bingbot, YandexBot, Baidu, DuckDuckBot, Applebot y rastreadores de vistas previas sociales con DNS inverso confirmado hacia adelante. Los resultados se almacenan en la caché de reputación durante `crawler_verification.cache_ttl` segundos. Desactivado por defecto porque añade consultas DNS al camino de la solicitud.

## Feed externo de reglas firmado

`Detection\RuleFeed` consume un sobre JSON firmado con Ed25519:

```json
{
  "payload": "base64url(JSON payload)",
  "signature": "base64url(Ed25519 signature over payload bytes)"
}
```

El payload decodificado es `{"rules":[{"name":"custom_rule","pattern":"/regex/i","category":"custom","score":80,"description":"..."}]}`. Se validan nombres, patrones PCRE, categorías, puntuaciones (1–100), descripciones y `max_rules`. El camino de la solicitud solo lee y verifica `rule_feed.cache_file`; nunca realiza E/S de red. Actualice la caché desde cron:

```bash
php tools/rules-feed.php
```

```php
$config['rule_feed'] = [
    'enabled' => true,
    'url' => 'https://rules.example/feed.json',
    'public_key' => getenv('PHP_SHIELD_RULE_FEED_PUBLIC_KEY'),
    'cache_file' => '/var/lib/php-shield/rules.json',
    'max_rules' => 200,
    'timeout' => 2,
];
```

Los nombres de reglas que colisionan con reglas integradas se ignoran. Una caché ausente o inválida registra un error y deja activas las reglas integradas (falla en abierto). Las reglas verificadas se almacenan en caché en proceso por ruta, mtime y tamaño; la extensión `sodium` es necesaria cuando `rule_feed.enabled` es true y se comprueba en la construcción.

## WebAuthn / passkeys

`Support\WebAuthn` es un verificador del lado del servidor para passkeys ES256 y RS256. Construye opciones de creación/autenticación, verifica los objetos de atestación de registro (datos del cliente, hash de RP ID, flags UP/AT, ID de credencial, clave COSE) con límites de profundidad y tamaño de payload CBOR, y verifica aserciones incluyendo origen, challenge, firma y contador de firmas.

```php
use Deynekin\PhpShield\Support\WebAuthn;

$challenge = WebAuthn::base64UrlEncode(random_bytes(32));
$options = WebAuthn::authenticationOptions('admin.example.test', $challenge, $credentialIds);

$counter = WebAuthn::verifyAssertion(
    $response['clientDataJSON'],
    $response['authenticatorData'],
    $response['signature'],
    $storedPublicKey,
    $challenge,
    'https://admin.example.test',
    'admin.example.test',
    $storedCounter
);

if ($counter === null) {
    throw new RuntimeException('Passkey authentication failed');
}
```

Las declaraciones de atestación no se validan en el registro; almacene credenciales solo tras una acción de admin autenticada. Rechace ID de credencial desconocidos y actualice el contador de firmas almacenado tras cada aserción exitosa.

## Transporte saliente con fijación SSRF

`Ip\SsrfGuard` valida el esquema (`http`/`https`), los puertos (80/443), rechaza credenciales, resuelve nombres de host y rechaza rangos IPv4/IPv6 de loopback, privados, enlace local, metadatos, multidifusión y reservados. `CurlTransport` resuelve el destino una vez y fija las direcciones públicas comprobadas con `CURLOPT_RESOLVE`, desactiva los proxies del entorno, exige HTTPS, desactiva redirecciones, valida nombres/valores de encabezados y activa la verificación TLS.

## Ayudantes de contraseñas y comprobación de contraseñas filtradas

`Support\PasswordPolicy` aplica comprobaciones de longitud, clases de caracteres, contraseñas comunes y nombre de usuario; `Support\PasswordHasher` prefiere Argon2id. `ThreatIntel\BreachedPasswordChecker` realiza una búsqueda de rango de k-anonimato de Have I Been Pwned (solo el prefijo SHA-1 de cinco caracteres sale del proceso). La comprobación HIBP está desactivada por defecto (`admin.reject_breached_passwords`) y falla en abierto ante errores del proveedor o de caché, aunque sigue devolviendo la respuesta del proveedor cuando está disponible.

## Escáner de malware / webshell

`Scanner\MalwareScanner` analiza archivos de la familia PHP en solo lectura en busca de nombres de webshell, `eval` ofuscado, ejecución de superglobales, escrituras de carga y patrones peligrosos de `preg_replace /e`; los enlaces simbólicos y los archivos de más de 2 MB se omiten.

```bash
php tools/malware-scan.php /var/www/app
php tools/malware-scan.php /var/www/app --json --ext=php,phtml --exclude=vendor
```

Códigos de salida: `0` sin hallazgos, `1` hallazgos, `2` uso o ruta inválida. Es una capa basada en firmas, no un sustituto de la monitorización de integridad de archivos ni de la respuesta a incidentes.

## `whitelisted_paths` canónicas

Las rutas en lista blanca omiten el análisis de payload y encabezados solo para coincidencias exactas o comodín `*`, mientras que los límites de tasa, bloqueos, GeoIP, verificación de rastreadores y reputación siguen ejecutándose. La coincidencia es deliberadamente estricta: las URI codificadas (`%`), con segmentos de punto (`..`), barras repetidas, barra invertida, caracteres de control y que no están en forma de origen nunca están en la lista blanca y siguen analizándose.
