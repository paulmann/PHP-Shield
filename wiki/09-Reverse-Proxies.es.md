# Proxies inversos e IP del cliente
[English](09-Reverse-Proxies.md) · [Русский](09-Reverse-Proxies.ru.md) · [Deutsch](09-Reverse-Proxies.de.md) · **Español** · [中文](09-Reverse-Proxies.zh.md) · [हिन्दी](09-Reverse-Proxies.hi.md)

Toda decisión —bloqueos, contadores, límites de tasa, reputación— se indexa por la dirección del
cliente. Equivocarse en esa dirección no solo produce malas estadísticas: produce una elusión.

## La regla

`X-Forwarded-For` se respeta **solo** cuando `REMOTE_ADDR` figura en `trusted_proxies`, y la cadena
se lee **de derecha a izquierda**, omitiendo los saltos de confianza. Una entrada se acepta solo
cuando cada salto a su derecha es un proxy de confianza; un salto mal formado o vacío detiene el
recorrido y vuelve a `REMOTE_ADDR`:

```text
X-Forwarded-For: 1.2.3.4, 203.0.113.9      (1.2.3.4 was supplied by the client, 203.0.113.9 appended by nginx)
REMOTE_ADDR:     10.0.0.5                  (trusted proxy)
→ client = 203.0.113.9
```

Leer la entrada más a la izquierda —la lectura intuitiva— entrega al cliente el control de su propia
identidad. Si esa dirección falsificada coincide con una entrada de `trusted_ips`, se elude todo el
shield. Fue un defecto real en 1.x, corregido en 2.0.0 y fijado por `IpResolverTest`.

`X-Real-IP` se usa solo desde un proxy de confianza **y solo cuando `X-Forwarded-For` está ausente**.
Prefiera la cadena completa `X-Forwarded-For`; configure el proxy perimetral para que sobrescriba (no
añada ni deje pasar) `X-Real-IP`. El modelo estándar de anexión para `X-Forwarded-For` lo gestiona el
recorrido de derecha a izquierda.

## Configuración

```php
$config['trusted_proxies'] = [
    '10.0.0.5',          // nginx on the same host
    '172.16.0.0/12',     // the load balancer network
];
```

Mantenga la lista exacta. Un `/8` que cubra más que sus proxies es el mismo error con otra forma.
Los rangos inválidos y los rangos comodín (`0.0.0.0/0`, `::/0`) se rechazan con
`ConfigurationException` en lugar de aceptar silenciosamente a cualquier par como proxy de confianza.

## Recetas

**nginx en el mismo host:**

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```php
$config['trusted_proxies'] = ['127.0.0.1', '::1'];
```

**Cloudflare:** la dirección del cliente está en `CF-Connecting-IP`, que la biblioteca no lee (es
otro encabezado que un cliente podría intentar definir). O bien restrinja el acceso al origen a los
rangos de Cloudflare y deje que `X-Forwarded-For` lleve la dirección, o bien lea `CF-Connecting-IP`
usted mismo y pase su propio `$server['REMOTE_ADDR']` a `inspect()`. Cloudflare publica sus rangos
actuales en <https://www.cloudflare.com/ips/> — copie la lista de allí en lugar de codificar una
instantánea antigua.

**AWS ALB / NLB:** ponga los CIDR de subred del balanceador de carga en `trusted_proxies`; los rangos
actuales de AWS se publican como JSON en <https://ip-ranges.amazonaws.com/ip-ranges.json> (filtre por
`region` y `service: "ELB"` / `"AMAZON"`). Verifique la lista después de que AWS anuncie cambios de
rangos.

**Dos proxies en fila** (CDN → nginx → PHP): la cadena es `client, cdn-edge`; leer de derecha a
izquierda y omitir los saltos de confianza termina en la dirección del borde de la CDN a menos que el
borde también esté en `trusted_proxies`. Enumere ambos saltos.

## IPv6

`IpResolver` normaliza IPv6 mediante `inet_ntop(inet_pton())`, incluidos los identificadores de zona
(`fe80::1%eth0`) y las formas comprimidas, de modo que `2001:db8::1` y `2001:0db8:0000::1` son la
misma dirección. IPv6 con asignación IPv4 (`::ffff:1.2.3.4`) se almacena como IPv4 simple `1.2.3.4`,
de modo que ambas grafías comparten una clave de bloqueo/incidente. La coincidencia CIDR en
`Ip\CidrMatcher` usa una sola comparación binaria para ambas familias.

## Verificar su configuración

Registre lo que decidió el shield, no lo que supone:

```php
error_log(json_encode([
    'remote' => $_SERVER['REMOTE_ADDR'] ?? null,
    'forwarded' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
    'client' => $decision['detail'],
]));
```

Luego envíe una solicitud con una entrada izquierda falsificada:

```bash
curl -H 'X-Forwarded-For: 127.0.0.1' https://example.test/
```

Si la respuesta muestra `127.0.0.1` como cliente, deténgase y corrija `trusted_proxies` antes de
activar el modo `block`: todas las demás protecciones dependen de esta.

Todo contexto de incidente de amenaza/límite de tasa ahora también incluye `client_ip` (resuelto) y
`remote_addr` (`REMOTE_ADDR` sin procesar), de modo que una discrepancia es visible en el diario
incluso cuando no hay error. Compruebe ambos cuando cambie la topología de proxies.
