# Panel de administración
[English](08-Admin-Dashboard.md) · [Русский](08-Admin-Dashboard.ru.md) · [Deutsch](08-Admin-Dashboard.de.md) · **Español** · [中文](08-Admin-Dashboard.zh.md) · [हिन्दी](08-Admin-Dashboard.hi.md)

`public/admin/index.php` es un panel de un solo archivo sobre la misma API de estado que usa la aplicación.

Muestra:

- estadísticas: incidentes por tipo y severidad, direcciones principales, número de bloqueos activos;
- los bloqueos activos, con la posibilidad de bloquear y desbloquear manualmente;
- la configuración efectiva con contraseñas, tokens y claves enmascarados.

## Modelo de seguridad

| Control | Comportamiento |
|---|---|
| Autenticación | `admin.username` más `admin.password_hash`; un hash vacío desactiva el inicio de sesión por completo |
| Comprobación de contraseñas filtradas | consulta opcional de k-anonimidad de Have I Been Pwned (`admin.reject_breached_passwords`); desactivada por defecto, falla en abierto ante errores del proveedor y de la caché |
| Autenticación de dos factores | TOTP opcional (`admin.totp_secret`, RFC 6238, 30 s, 6 dígitos) exigido cuando está configurado; el secreto debe ser base32 válido que decodifique a ≥16 bytes, y cada paso de tiempo es de un solo uso mediante `php_shield_totp_counters` |
| Limitación de inicio de sesión | limitación por IP a través del limitador de tasa (`admin.login_limit` / `admin.login_window`, 5 intentos por 300 s) que falla cerrado para el inicio de sesión de administración; un bloqueo persistente del lado del servidor en `php_shield_admin_login_attempts` (5 fallos → 5 min, sobrevive a la pérdida de la cookie) más el bloqueo de sesión como defensa en profundidad |
| Sesión | id regenerado al iniciar sesión, modo estricto de sesión, tiempo de espera por inactividad `admin.session_timeout` (1 h) |
| Cookie | `HttpOnly`, `SameSite=Strict` por defecto, `Secure` en HTTPS |
| CSRF | cada POST, incluido el inicio de sesión, lleva un token por sesión que rota tras cada cambio de estado exitoso |
| Registro de auditoría | inicio de sesión correcto/fallido, cierre de sesión, bloqueo y desbloqueo se registran como incidentes `admin_*` con la IP del cliente y se muestran en el panel |
| Credenciales de base de datos | `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` son obligatorias desde el entorno; sin respaldo a `root` ni a una contraseña vacía |
| Lista blanca de IP | `admin.allowed_ips`; vacío está desactivado y el panel muestra un aviso |
| Salida | el volcado de configuración enmascara las credenciales antes de renderizar; el contexto de incidentes se escapa en HTML |

El volcado enmascarado no es una licencia para poner un secreto en el archivo de configuración: lea las claves del
entorno y mantenga el archivo de administración fuera del control de versiones (`.gitignore` ya excluye
`/public/admin/config.php`).

## Activarlo

```bash
php -r "echo password_hash(getenv('PHP_SHIELD_ADMIN_PASSWORD'), PASSWORD_DEFAULT), PHP_EOL;"
```

```php
$config['admin'] = [
    'enabled' => true,
    'username' => 'admin',
    'password_hash' => getenv('PHP_SHIELD_ADMIN_HASH'),
    'session_timeout' => 3600,
    'cookie_samesite' => 'Strict',
    'cookie_secure' => null,          // null = decide from $_SERVER['HTTPS']
    'login_limit' => 5,               // IP login attempts per window
    'login_window' => 300,            // seconds
    'totp_secret' => '',              // optional base32 TOTP secret
    'reject_breached_passwords' => false, // optional HIBP k-anonymity check on login
    'allowed_ips' => [],              // empty = no IP restriction (default, warning shown)
];
```

`public/admin/index.php` lee `DB_HOST`, `DB_USER`, `DB_PASS` y `DB_NAME` del entorno; se niega a iniciarse (HTTP 500) si
alguno falta o está vacío. `config/production.php` lee
`PHP_SHIELD_ADMIN_HASH`, `PHP_SHIELD_ADMIN_TOTP_SECRET` y `PHP_SHIELD_ADMIN_ALLOWED_IPS`.
Una anulación opcional de `PHP_SHIELD_CONFIG` debe resolverse dentro de la raíz del proyecto (o dentro de
`PHP_SHIELD_CONFIG_DIR`); de lo contrario, el panel registra el rechazo y devuelve 500. Cuando el limitador de inicio de sesión
o el almacén de autenticación persistente fallan, el inicio de sesión se deniega con 503 y se registra; el tráfico de visitantes mantiene
el contrato separado de falla en abierto.

## Autenticación de dos factores

Establezca `admin.totp_secret` con el secreto base32 de una aplicación de autenticación (al menos 16 bytes decodificados). El
formulario de inicio de sesión pide entonces un código de 6 dígitos; un código incorrecto, ausente o reproducido hace fallar el inicio de sesión y cuenta
para el bloqueo. El paso de tiempo aceptado más alto se almacena por secreto, así que un código capturado no puede
usarse de nuevo en la ventana de tolerancia ni siquiera desde una sesión nueva; un código de la siguiente ventana funciona.
Un secreto base32 inválido o demasiado corto lanza `ConfigurationException` en la construcción. Deje la clave
vacía para desactivar 2FA.

## Lista blanca de IP

La compuerta está **desactivada por defecto**: un `admin.allowed_ips` vacío permite a todos llegar al formulario de inicio de sesión, que
aún necesita el hash de contraseña, y el panel muestra un aviso mientras la lista está vacía. Complete la lista
y el panel responde `403` a cualquier otra dirección, antes de que el dashboard abra una conexión a la base de datos.
Las entradas se validan de forma anticipada; un CIDR inválido lanza `ConfigurationException`.

```php
'allowed_ips' => [
    '203.0.113.0/24',   // office network
    '198.51.100.7',     // jump host (/32)
    '2001:db8::/32',    // IPv6
],
```

- se aceptan tanto CIDR IPv4 como IPv6; una dirección sin máscara significa `/32`;
- una única cadena (`'203.0.113.0/24, 198.51.100.7'`) también funciona, lo que conviene a la configuración controlada por entorno;
- detrás de un proxy, añada el proxy a `trusted_proxies`: la compuerta resuelve la dirección del cliente con las
  mismas reglas que el shield, y un `X-Forwarded-For` no confiable se ignora a propósito;
- un panel inaccesible es peor que uno restringido: tenga en cuenta la ruta de emergencia (autenticación del servidor web o una
  VPN) antes de activar la lista, y verifique desde una red que *sí* esté en ella.

Comprobación rápida sin navegador:

```php
$access = new Deynekin\PhpShield\Admin\AdminAccess($config);
$access->allows('203.0.113.9');   // true
```

Sírvalo solo sobre HTTPS y restrinja la ruta también a nivel del servidor web: una lista blanca de IP, una
VPN o autenticación HTTP delante. El formulario es tan fuerte como la contraseña, y la
contraseña es lo único que separa a un atacante de un botón de «bloquear permanentemente».

## Operarlo

- **Desbloquear tras un falso positivo.** Encuentre la dirección en los bloqueos activos, desbloquéela y luego ajuste la regla
  que se disparó (véase [Reglas de detección](03-Detection-Rules.es.md)).
- **Los bloqueos permanentes son para revisiones, no para reflejos.** Revise primero la bitácora: una dirección repetida
  con muchos hallazgos de baja severidad es un escáner; un solo hallazgo desde una red de cliente suele ser un
  falso positivo.
- **La vista de configuración es un diagnóstico.** Si el panel muestra `mode = monitor` cuando
  esperaba bloqueos, la configuración desplegada no es la que cree.

## Registro de auditoría

Las acciones de administración escriben incidentes `admin_login_success`, `admin_login_failed`, `admin_logout`, `admin_block` y
`admin_unblock` (con `client_ip` en el contexto); los 20 más recientes se listan en
el panel. Los registros de inicio de sesión fallido se limitan por dirección para que un intento de fuerza bruta no pueda inundar
la bitácora.

## No incluido a propósito

- cuentas y roles multiusuario: el panel es una herramienta de un solo operador;
- edición de la configuración desde el navegador: un formulario web que reescriba la configuración de seguridad es una
  superficie de escalada de privilegios;
- emisión de tokens de API: integre la API de estado en su propio panel de administración.
