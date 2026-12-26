# Reverse-Proxys und Client-IP
[English](09-Reverse-Proxies.md) · [Русский](09-Reverse-Proxies.ru.md) · **Deutsch** · [Español](09-Reverse-Proxies.es.md) · [中文](09-Reverse-Proxies.zh.md) · [हिन्दी](09-Reverse-Proxies.hi.md)

Jede Entscheidung — Sperren, Zähler, Ratenlimits, Reputation — ist auf die Client-Adresse geschlüsselt. Eine falsche
Client-Adresse erzeugt nicht nur schlechte Statistiken: Sie erzeugt eine Umgehung.

## Die Regel

`X-Forwarded-For` wird **nur** beachtet, wenn `REMOTE_ADDR` in `trusted_proxies` aufgeführt ist, und die Kette
wird **von rechts nach links** gelesen, wobei vertrauenswürdige Hops übersprungen werden. Ein Eintrag wird nur akzeptiert, wenn jeder Hop zu
seiner Rechten ein vertrauenswürdiger Proxy ist; ein fehlerhafter oder leerer Hop stoppt den Durchlauf und fällt auf
`REMOTE_ADDR` zurück:

```text
X-Forwarded-For: 1.2.3.4, 203.0.113.9      (1.2.3.4 was supplied by the client, 203.0.113.9 appended by nginx)
REMOTE_ADDR:     10.0.0.5                  (trusted proxy)
→ client = 203.0.113.9
```

Den linkesten Eintrag zu lesen — die intuitive Lesart — gibt dem Client die Kontrolle über seine eigene Identität. Wenn
diese gefälschte Adresse zufällig zu einem `trusted_ips`-Eintrag passt, wird das gesamte Shield umgangen. Das war ein
realer Fehler in 1.x, behoben in 2.0.0 und durch `IpResolverTest` abgesichert.

`X-Real-IP` wird nur von einem vertrauenswürdigen Proxy **und nur dann verwendet, wenn `X-Forwarded-For` fehlt**. Bevorzugen Sie die
vollständige `X-Forwarded-For`-Kette; konfigurieren Sie den Edge-Proxy so, dass er `X-Real-IP` überschreibt (nicht anhängt oder durchreicht).
Das Standard-Append-Modell für `X-Forwarded-For` wird durch den Rechts-nach-links-Durchlauf behandelt.

## Konfiguration

```php
$config['trusted_proxies'] = [
    '10.0.0.5',          // nginx on the same host
    '172.16.0.0/12',     // the load balancer network
];
```

Halten Sie die Liste exakt. Ein `/8`, das mehr als Ihre Proxys abdeckt, ist derselbe Fehler in anderer Form.
Ungültige Bereiche und Catch-all-Bereiche (`0.0.0.0/0`, `::/0`) werden mit
`ConfigurationException` abgelehnt, statt stillschweigend jeden Peer als vertrauenswürdigen Proxy zu akzeptieren.

## Rezepte

**nginx auf demselben Host:**

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```php
$config['trusted_proxies'] = ['127.0.0.1', '::1'];
```

**Cloudflare:** Die Client-Adresse steht in `CF-Connecting-IP`, das die Bibliothek nicht liest (es ist
ein weiterer Header, den ein Client zu setzen versuchen könnte). Beschränken Sie entweder den Ursprungszugriff auf Cloudflare-Bereiche und lassen Sie
`X-Forwarded-For` die Adresse tragen, oder lesen Sie `CF-Connecting-IP` selbst und übergeben Ihr eigenes
`$server['REMOTE_ADDR']` an `inspect()`. Cloudflare veröffentlicht seine aktuellen Bereiche unter
<https://www.cloudflare.com/ips/> — kopieren Sie die Liste von dort, statt einen alten Stand fest zu kodieren.

**AWS ALB / NLB:** Tragen Sie die CIDRs des Load-Balancer-Subnetzes in `trusted_proxies` ein; die aktuellen AWS-Bereiche
werden als JSON unter <https://ip-ranges.amazonaws.com/ip-ranges.json> veröffentlicht (nach `region` und
`service: "ELB"` / `"AMAZON"` filtern). Prüfen Sie die Liste, nachdem AWS Bereichsänderungen angekündigt hat.

**Zwei Proxys hintereinander** (CDN → nginx → PHP): Die Kette ist `client, cdn-edge`; von rechts nach links lesen
und vertrauenswürdige Hops überspringen landet auf der CDN-Edge-Adresse, sofern der Edge nicht auch in `trusted_proxies` steht.
Listen Sie beide Hops auf.

## IPv6

`IpResolver` normalisiert IPv6 über `inet_ntop(inet_pton())`, einschließlich Zonenbezeichnern
(`fe80::1%eth0`) und komprimierten Formen, sodass `2001:db8::1` und `2001:0db8:0000::1` dieselbe
Adresse sind. IPv4-gemapptes IPv6 (`::ffff:1.2.3.4`) wird als reines IPv4 `1.2.3.4` gespeichert, sodass beide Schreibweisen
einen Sperr-/Vorfallschlüssel teilen. CIDR-Abgleich in `Ip\CidrMatcher` verwendet einen einzelnen binären Vergleich für
beide Familien.

## Ihre Einrichtung überprüfen

Protokollieren Sie, was das Shield entschieden hat, nicht was Sie annehmen:

```php
error_log(json_encode([
    'remote' => $_SERVER['REMOTE_ADDR'] ?? null,
    'forwarded' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
    'client' => $decision['detail'],
]));
```

Senden Sie dann eine Anfrage mit einem gefälschten linkesten Eintrag:

```bash
curl -H 'X-Forwarded-For: 127.0.0.1' https://example.test/
```

Wenn die Antwort `127.0.0.1` als Client zeigt, stoppen Sie und korrigieren Sie `trusted_proxies`, bevor Sie den `block`-Modus
aktivieren: Jeder andere Schutz steht hinter diesem.

Jeder Bedrohungs-/Ratenlimit-Vorfallskontext trägt jetzt außerdem `client_ip` (aufgelöst) und `remote_addr`
(rohes `REMOTE_ADDR`), sodass eine Abweichung im Journal sichtbar ist, auch wenn kein Fehler vorliegt. Prüfen Sie beide,
wenn Sie die Proxy-Topologie ändern.
