# अपग्रेड
[English](12-Upgrading.md) · [Русский](12-Upgrading.ru.md) · [Deutsch](12-Upgrading.de.md) · [Español](12-Upgrading.es.md) · [中文](12-Upgrading.zh.md) · **हिन्दी**

## 2.2.1 से 3.0.0 तक अपग्रेड

3.0.0 एक ब्रेकिंग रनटाइम रिलीज़ है: **PHP 8.5.14+ आवश्यक है** (`composer.json` में `php >= 8.5.14` आवश्यक है, CI PHP 8.5.14 पर चलता है)। PHP 8.1–8.5.13 वाले इंस्टॉलेशन को पहले अपग्रेड करना होगा।

1. 2.2.1 से आगे कोई अनिवार्य स्कीमा परिवर्तन नहीं जोड़ा गया है; यदि आपने अभी तक नहीं किया है तो `../migrations/schema.sql` लागू कीजिए।
2. नए वैकल्पिक कॉन्फ़िगरेशन ब्लॉकों की समीक्षा कीजिए: `blocked_ranges`, `whitelisted_paths`, `crawler_verification`, `geoip`, `rule_feed` और `admin.reject_breached_passwords`। वे डिफ़ॉल्ट रूप से बंद/खाली हैं।
3. `whitelisted_paths` अब केवल कैनोनिकल origin-form पाथ से मेल खाता है; एनकोडेड, डॉट-सेगमेंट, दोहराए गए स्लैश वाले या विकृत URI पेलोड/हेडर स्कैनिंग से आगे जारी रहते हैं। मौजूदा प्रविष्टियों को फिर से जाँचिए।
4. `CurlTransport` अब public गंतव्य पतों को resolve और pin करता है, environment प्रॉक्सी बंद करता है, HTTPS आवश्यक करता है और हेडर सत्यापित करता है। `CurlTransport` के अलावा कस्टम आउटबाउंड ट्रांसपोर्ट को समतुल्य SSRF नियम लागू करने चाहिए।
5. हस्ताक्षरित नियम फ़ीड उपयोग करने के लिए `rule_feed.public_key`/`url`/`cache_file` सेट कीजिए और cron से `php tools/rules-feed.php` चलाइए; अनुरोध पथ केवल cache फ़ाइल सत्यापित करता है।
6. GeoIP देश-ब्लॉकिंग उपयोग करने के लिए `CIDR,ISO3166` पंक्तियों की CSV दीजिए और `geoip` सक्षम कीजिए; अज्ञात देश fail open होते हैं।
7. `Support\WebAuthn` और `tools/malware-scan.php` अतिरिक्त (additive) कंपोनेंट हैं और मौजूदा एडमिन लॉगिन व्यवहार को नहीं बदलते।

## 2.2.0 से 2.2.1 तक अपग्रेड

2.2.1 पीछे की ओर संगत सुरक्षा रिलीज़ है; सभी V-01…V-14 ऑडिट फ़िक्स शामिल हैं।

1. `auto_migrate = false` हो तो `../migrations/schema.sql` लागू कीजिए: यह
   `php_shield_admin_login_attempts` (सर्वर-साइड एडमिन लॉकआउट) और `php_shield_totp_counters`
   (सिंगल-यूज़ TOTP स्टेप) जोड़ता है। `php_shield_rate_counters` को किसी DDL बदलाव की ज़रूरत नहीं;
   लिमिटर अब प्रति key/window bucket एक पंक्ति लिखता है और पुरानी पंक्तियाँ अनदेखी कर सामान्य रूप से prune होती हैं। वर्कर को अब स्पष्ट रूप से गैर-खाली `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME` चाहिए।
2. IPv4-mapped IPv6 रूप में दर्ज मौजूदा ब्लॉक (`::ffff:1.2.3.4`) अब नए कैनोनिकल key `1.2.3.4` से मेल नहीं खाते। सक्रिय पंक्तियों को `../migrations/schema.sql` में दिए SELECT से जाँचिए
   और उन्हें dotted IPv4 key के तहत merge/फिर से जोड़िए; ऐतिहासिक इंसिडेंट जैसे दर्ज हैं वैसे रह सकते हैं।
3. `trusted_ips` जाँचिए: अमान्य प्रविष्टियाँ, अकेला `0.0.0.0`/`::` और `/0` रेंज अब
   `ConfigurationException` फेंकते हैं। `trusted_proxies` में यह 2.2 में ही लागू था।
4. `inspect()` के कॉलर को अब डिफ़ॉल्ट रूप से नियम नामों के बजाय `findings => ['security_policy_violation']` मिलता है। `'expose_findings' => true` केवल तब सेट कीजिए जब कॉलर पुराने नामों पर निर्भर हो; इंसिडेंट जर्नल में हमेशा विस्तृत नाम होते हैं।
5. यदि `PHP_SHIELD_CONFIG` प्रोजेक्ट के बाहर संकेत करता है, तो `PHP_SHIELD_CONFIG_DIR` को उसकी अनुमत डायरेक्टरी पर सेट कीजिए या उसे प्रोजेक्ट के अंदर ले जाइए। अमान्य override अस्वीकार होते हैं (एडमिन 500, वर्कर 2)।
6. `admin.totp_secret` निर्माण के समय सत्यापित होता है (वैध base32, ≥16 decoded bytes)। एडमिन लॉगिन विफलताएँ अब सर्वर-साइड भी सहेजी जाती हैं (सेशन खोने पर भी बनी रहती हैं), TOTP कोड सिंगल-यूज़ हैं, और अनुपलब्ध लॉगिन लिमिटर/लॉकआउट 503 के साथ लॉगिन अस्वीकार करता है। इस जानबूझकर fail-closed एडमिन पथ की मॉनिटरिंग सेट कीजिए; विज़िटर अनुरोध fail-open रहते हैं।
7. रेट लिमिटिंग अब भारित दो-बकेट स्लाइडिंग विंडो है (MySQL bucket पंक्तियाँ; Redis परमाणु Lua hash)। पुराने वर्ज़न की Redis string keys पहले उपयोग पर हटा दी जाती हैं। किसी कॉन्फ़िगरेशन बदलाव की ज़रूरत नहीं।

## 2.1 से 2.2 तक अपग्रेड

2.2 पीछे की ओर संगत है; कोई API ब्रेक आवश्यक नहीं है।

1. `../migrations/schema.sql` लागू कीजिए: डेटाबेस लिमिटर अब `php_shield_rate_counters` का उपयोग करता है
   (fixed-window परमाणु काउंटर)। 2.1 की टेबल `php_shield_rate_limit` अब नहीं लिखी जाती और नई टेबल की उपस्थिति सत्यापित करने के बाद उसे drop किया जा सकता है। यदि `auto_migrate` `true` है तो नई टेबल स्वचालित रूप से बन जाती है।
2. `public/admin/index.php` को अब environment में `DB_HOST`, `DB_USER`, `DB_PASS` और `DB_NAME` चाहिए — `root`/खाली-पासवर्ड fallback हटा दिया गया है।
3. वैकल्पिक: `admin.allowed_ips`, `admin.totp_secret` सेट कीजिए और `admin.login_limit` /
   `admin.login_window` की समीक्षा कीजिए; प्रीसेट के लिए `../config/production.php` देखिए।
4. डिटेक्शन अब पैरामीटर नाम, raw bodies/JSON (`scan_raw_body`), अतिरिक्त हेडर (`scan_headers`) स्कैन करता है और पेलोड को तीन बार तक decode करता है; यदि आपके ट्रैफ़िक में असामान्य JSON या हेडर हैं तो एक दिन `monitor` में चलाइए और ज़रूरत पड़ने पर `scan_headers` ट्यून कीजिए।
5. `trusted_proxies` अब अमान्य CIDR और catch-all रेंज (`0.0.0.0/0`, `::/0`) को `ConfigurationException` के साथ अस्वीकार करता है; तैनाती से पहले ऐसी प्रविष्टियाँ ठीक कीजिए।

## SecurityMiddleware 1.x से अपग्रेड

2.0 एक जानबूझकर किया गया ब्रेक है। पैकेज का नाम बदल गया, निर्णय इंजन अपनी अलग क्लास में चला गया, और स्टेट क्लास ने डिटेक्ट करने की क्षमता खो दी। नीचे सब कुछ यांत्रिक है, सिवाय अंतिम बिंदु के।

## क्या बदला

| 1.x | 2.0 |
|---|---|
| पैकेज `deynekin/security-middleware` | पैकेज `paulmann/php-shield`, namespace `Deynekin\PhpShield\` |
| `SecurityMiddleware::isRequestAllowed()` निर्णय देता था | `Middleware\Shield::inspect()` निर्णय देता है; `isRequestAllowed()` boolean facade के रूप में बना रहता है |
| एक ही क्लास डिटेक्ट और स्टोर करती थी | `Shield` डिटेक्ट करता है, `SecurityMiddleware` स्टोर करता है (ADR-005) |
| `ShieldFactory::create()` middleware लौटाता था | `Shield` लौटाता है; `createWithComponents()` को MySQL नहीं चाहिए |
| उच्च स्कोर के लिए निश्चित ब्लॉक अवधि | गंभीरता-आधारित अवधियाँ |
| `BlockStoreInterface::block($ip, $reason)` | `block($ip, $reason, $severity)`; `countIncidents()` और `getRecentIncidents()` आवश्यक हैं |
| डिफ़ॉल्ट `mode` `block` था, `trusted_ips` प्राइवेट रेंज को छूट देता था | डिफ़ॉल्ट `monitor`, केवल loopback |
| — | AbuseIPDB.com / AbuseIPDB.ru प्रतिष्ठा |

## एंट्री पॉइंट का माइग्रेशन

```php
// 1.x
$middleware = new SecurityMiddleware($config, $mysqli);
if (!$middleware->isRequestAllowed($_POST, $_SERVER)) {
    http_response_code(403);
    exit;
}
```

```php
// 2.0
$shield = ShieldFactory::create($config, $mysqli);
$decision = $shield->inspect($_POST + $_GET, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}
```

यदि आपको केवल boolean चाहिए, तो `$shield->isRequestAllowed($request, $server)` अभी भी मौजूद है — पर आप कारण खो देते हैं, जो उपयोगकर्ता की शिकायत पर आपको चाहिए होता है।

## स्टेट कॉल का माइग्रेशन

```php
// 1.x
$middleware->blockIp($ip, 'scanner');
// 2.0
$shield->middleware()->blockIp($ip, 'scanner', SecurityMiddleware::SEVERITY_HIGH);
```

`recordIncident()`, `recordFailedAttempt()`, `activeBlocks()`, `stats()` और `cleanup()` बिना बदलाव के स्टेट ऑब्जेक्ट पर चले गए। गंभीरता स्थिरांक `Middleware\SecurityMiddleware` पर रहते हैं (`SEVERITY_LOW`, `SEVERITY_MEDIUM`, `SEVERITY_HIGH`, `SEVERITY_CRITICAL`)।

## कस्टम स्टोर का माइग्रेशन

नया signature और दो आवश्यक incident methods लागू कीजिए:

```php
public function block(string $ip, string $reason, string $severity = 'medium'): void;
public function countIncidents(string $ip, int $seconds): int;
public function getRecentIncidents(int $limit): array;
```

वैकल्पिक क्षमताएँ वैकल्पिक ही रहती हैं: `FailedAttemptStoreInterface` और `MaintenanceStoreInterface`। केवल `BlockStoreInterface` लागू करने वाला स्टोर चलता रहता है — काउंटर और cleanup बस उपलब्ध नहीं होते।

## स्कीमा माइग्रेशन

`auto_migrate` `severity` कॉलम और दो नई टेबल जोड़ता है। प्रोडक्शन में `../migrations/schema.sql` लागू कीजिए और `auto_migrate = false` रखिए। रनटाइम DDL और स्कीमा फ़ाइल के बीच का ड्रिफ्ट (F-15) ठीक कर दिया गया है, इसलिए दोनों रास्ते एक ही टेबल सेट बनाते हैं।

## जानबूझकर बदलने वाली एक चीज़

डिफ़ॉल्ट मोड अब `monitor` है, और `trusted_ips` प्राइवेट रेंज को छूट नहीं देता। पुराने डिफ़ॉल्ट पर निर्भर तैनाती को "ब्लॉक करना बंद हो गया" जैसा दिखेगा:

1. कुछ दिनों तक `monitor` में चलाइए और जर्नल पढ़िए;
2. `trusted_ips` को उन नेटवर्क्स पर सेट कीजिए जिन पर आप वास्तव में भरोसा करते हैं — उससे कुछ भी व्यापक नहीं;
3. `block` पर स्विच कीजिए।

यही इच्छित क्रम है: 1.x के डिफ़ॉल्ट या तो असली उपयोगकर्ताओं को ब्लॉक करते थे या पूरे नेटवर्क्स को छूट देते थे, और दोनों ही फ़ीचर नहीं बल्कि दोष हैं।
