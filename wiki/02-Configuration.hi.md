# कॉन्फ़िगरेशन संदर्भ
[English](02-Configuration.md) · [Русский](02-Configuration.ru.md) · [Deutsch](02-Configuration.de.md) · [Español](02-Configuration.es.md) · [中文](02-Configuration.zh.md) · **हिन्दी**

`../config/default.php` टिप्पणीयुक्त संदर्भ है; नीचे दिया हर डिफ़ॉल्ट उसी से उद्धृत है। कॉन्फ़िगरेशन को
`Support\Config` के ज़रिए पढ़िए — गलत प्रकार, अज्ञात मोड या अज्ञात नियम नाम सुरक्षा को चुपचाप बंद करने के
बजाय `Deynekin\PhpShield\Exception\ConfigurationException` फेंकता है।

## स्विच और मोड

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `enabled` | `true` | पूरे शील्ड के लिए मास्टर स्विच |
| `mode` | `monitor` | `monitor`, `challenge`, `block`; कोई भी अन्य मान exception फेंकता है |
| `enable_content_scanning` | `true` | GET/POST पेलोड स्कैन करें |
| `enable_header_scanning` | `true` | अनुरोध हेडर स्कैन करें (User-Agent और `scan_headers`) |
| `scan_request_uri` | `true` | `REQUEST_URI` भी स्कैन करें: जो पैरामीटर एप्लिकेशन तक कभी नहीं पहुँचते वे भी सर्वर तक आते हैं |
| `scan_raw_body` | `true` | कच्ची बॉडी स्कैन करें; JSON पुनरावर्ती रूप से खोली जाती है, कॉलर इसे पाँचवें `inspect()` आर्ग्युमेंट के रूप में भेज सकता है |
| `max_body_scan_bytes` | `65536` | बॉडी स्कैनिंग की कठोर सीमा; इससे अधिक घोषित `Content-Length` पर `php://input` पढ़ना पूरी तरह छूट जाता है |
| `scan_headers` | `HTTP_REFERER`, `HTTP_ORIGIN`, `HTTP_COOKIE`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_REAL_IP` | हर सक्षम नियम से जाँचे जाने वाले अतिरिक्त अनुरोध हेडर |
| `incident_throttle_seconds` | `600` | एक पते से बार-बार आने वाली monitor/flag फ़ाइंडिंग हर विंडो में अधिकतम एक बार जर्नल होती है |

## सीमाएँ और अवधियाँ

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `block_threshold` | `50` | `block` मोड में ब्लॉक करने वाला स्कोर |
| `challenge_threshold` | `30` | `challenge` मोड में अस्वीकार किया जाने वाला स्कोर |
| `suspicious_threshold` | `20` | हर 10 मिनट में एक बार जर्नल, कभी ब्लॉक नहीं |
| `expose_findings` | `false` | निर्णय के `findings` में मिले नियमों के नाम लौटाता है; डिफ़ॉल्ट रूप से कॉलर को सामान्य `security_policy_violation` मिलता है और विवरण इंसिडेंट जर्नल में रहते हैं |
| `block_duration` | `3600` | आधार अवधि सेकंड में, गंभीरता से गुणा होती है |
| `rate_limit_block_duration` | `300` | रेट लिमिट टूटने पर लागू ब्लॉक |
| `max_failed_attempts` | `25` | एक पते के ब्लॉक होने से पहले विफल लॉगिन; `0` बंद करता है |

`severity_block_multipliers` गंभीरता को अवधि गुणक से जोड़ता है: `low` 0.5, `medium` 1.0, `high`
4.0, `critical` 12.0। डिफ़ॉल्ट `block_duration` के साथ यह 30 मिनट, 1 घंटा, 4 घंटे और 12
घंटे है। परमानेंट ब्लॉक कभी अपने आप नहीं होता।

## पते

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `trusted_ips` | `127.0.0.1`, `::1` | यहाँ का हर पता **सभी** जाँचों को बायपास करता है और कभी गिना नहीं जाता; अमान्य एंट्री, अकेला `0.0.0.0`/`::` और सर्व-ग्राही `/0` रेंज निर्माण के समय `ConfigurationException` फेंकते हैं |
| `trusted_proxies` | खाली | केवल ये `X-Forwarded-For` / `X-Real-IP` सेट कर सकते हैं; चेन दाएँ से बाएँ पढ़ी जाती है; अमान्य रेंज और सर्व-ग्राही रेंज (`0.0.0.0/0`, `::/0`) `ConfigurationException` फेंकते हैं |
| `blocked_ranges` | खाली | सटीक IP, CIDR, IPv4 वाइल्डकार्ड/ग्रुप रेंज (`192.0.2.*`, `192.0.2.[1-100]`) और रेखीय रेंज (`192.0.2.1-192.0.2.100`), ब्लॉक स्टोर से पहले जाँचे जाते हैं |
| `whitelisted_paths` | खाली | canonical URL पाथ पैटर्न (`/health`, `/api/public/*`) जो पेलोड/हेडर स्कैनिंग छोड़ते हैं; रेट लिमिट, ब्लॉक, GeoIP, क्रॉलर सत्यापन और प्रतिष्ठा अभी भी लागू रहते हैं; एनकोडेड/ट्रैवर्सल/बार-बार-स्लैश वाले पाथ कभी व्हाइटलिस्ट नहीं होते |
| `crawler_verification.enabled` | `false` | दावा किए गए क्रॉलरों का FCrDNS सत्यापन (अनुरोध पथ में DNS lookup जोड़ता है; परिणाम प्रतिष्ठा कैश में कैश होते हैं) |
| `crawler_verification.cache_ttl` | `3600` | क्रॉलर सत्यापन परिणाम कितने सेकंड कैश रहता है |
| `geoip.enabled` | `false` | लोकल GeoIP CSV से देश-ब्लॉकिंग सक्षम करें ([अतिरिक्त सुरक्षा](16-Additional-Protections.hi.md) देखें) |
| `geoip.database_path` | खाली | `CIDR,ISO3166` पंक्तियों की CSV (IPv4 और IPv6 CIDR) |
| `geoip.blocked_countries` | `[]` | `403 country_blocked` से मना किए जाने वाले ISO alpha-2 कोड (`monitor` में जर्नल) |
| `geoip.allowed_countries` | `[]` | गैर-खाली allow list पहुँच को इन्हीं देशों तक सीमित करती है |
| `rule_feed.enabled` | `false` | कैश किए गए Ed25519 envelope से हस्ताक्षरित अतिरिक्त नियम लोड करें |
| `rule_feed.url` | खाली | `tools/rules-feed.php` द्वारा प्रयुक्त HTTPS फ़ीड URL |
| `rule_feed.public_key` | खाली | base64 Ed25519 सार्वजनिक कुंजी (32 बाइट) |
| `rule_feed.cache_file` | खाली | अनुरोध पथ पर पढ़ी और सत्यापित की जाने वाली लोकल कैश फ़ाइल |
| `rule_feed.max_rules` | `200` | एक envelope से स्वीकार किए जाने वाले अधिकतम नियम |
| `rule_feed.timeout` | `2` | फ़ीड अपडेट टाइमआउट सेकंड में |

दोनों सूचियाँ छोटी रखिए। `trusted_ips` में ऐसी एंट्री जिस तक कोई क्लाइंट नकली फ़ॉरवर्डेड हेडर से पहुँच सके,
पूरा बायपास है — यह दोष 1.x में मौजूद था और अब `IpResolverTest` से कवर है।

## रेट लिमिट

```php
'rate_limits' => [
    'minute' => ['limit' => 60,    'window' => 60],
    'hour'   => ['limit' => 1000,  'window' => 3600],
    'day'    => ['limit' => 10000, 'window' => 86400],
],
```

हर एंट्री `['limit' => int, 'window' => seconds]` है और हर पता तथा एंडपॉइंट पर लागू होती है। बैकएंड के लिए
[रेट लिमिटिंग](07-Rate-Limiting.hi.md) देखें।

## डिटेक्शन नियम

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `enabled_rules` | सभी चौदह | `sql_injection`, `xss`, `command_injection`, `path_traversal`, `file_inclusion`, `suspicious_header`, `xxe`, `ssti`, `nosql_injection`, `deserialization`, `webshell`, `header_injection`, `ssrf`, `probe_path`; अज्ञात नाम exception फेंकता है |
| `rules.<name>.enabled` | `true` | रजिस्ट्री संपादित किए बिना ट्यूनिंग के लिए प्रति-नियम स्विच |

नियम स्कोर और पैटर्न: [डिटेक्शन नियम](03-Detection-Rules.hi.md)।

## IP प्रतिष्ठा

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `ip_reputation.enabled` | `false` | प्रतिष्ठा quota और नेटवर्क समय खर्च करती है; इसे जानबूझकर सक्षम कीजिए |
| `ip_reputation.block_score` | `75` | ब्लॉक करने वाला `abuseConfidenceScore` |
| `ip_reputation.flag_score` | `25` | केवल जर्नल होने वाला स्कोर |
| `ip_reputation.cache_ttl` | `86400` | कैश किए उत्तर पर कितने सेकंड भरोसा किया जाता है |
| `ip_reputation.max_age_days` | `90` | API को भेजा जाने वाला `maxAgeInDays` |
| `ip_reputation.timeout` | `2` | प्रति-अनुरोध टाइमआउट सेकंड में |
| `ip_reputation.circuit_breaker.failures` | `5` | प्रदाता छोड़े जाने से पहले लगातार त्रुटियाँ |
| `ip_reputation.circuit_breaker.cooldown` | `120` | टूटे प्रदाता को कितने सेकंड छोड़ा जाता है |
| `ip_reputation.max_queue` | `10000` | प्रतीक्षारत कतार पर कठोर सीमा; `0` = असीमित |
| `ip_reputation.providers[]` | `.com`, फिर `.ru` | क्रम से आज़माए जाते हैं; कुंजियाँ `api_key_env` से आती हैं |

पूरा व्यवहार, quota प्रबंधन और fallback सीढ़ी: [IP प्रतिष्ठा](04-IP-Reputation.hi.md)।

## स्टोरेज और रेट लिमिटर

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `auto_migrate` | `true` | पहले उपयोग पर टेबल बनाएँ; प्रोडक्शन में `false` करें और `../migrations/schema.sql` लगाएँ (`../config/production.php` ऐसा करता है) |
| `rate_limiter` | `database` | `database` या `redis`; कोई अन्य मान exception फेंकता है |
| `redis.host`, `redis.port` | `127.0.0.1`, `6379` | `RedisRateLimiter` के लिए कनेक्शन |
| `redis.password` | `null` | डैशबोर्ड डंप में मास्क किया जाता है |
| `redis.database` | `0` | Redis डेटाबेस इंडेक्स |
| `redis.prefix` | `phpshield:rl:` | कुंजी उपसर्ग |

## एडमिन

| कुंजी | डिफ़ॉल्ट | टिप्पणियाँ |
|---|---|---|
| `admin.enabled` | `true` | डैशबोर्ड की उपलब्धता |
| `admin.username` | `admin` | लॉगिन नाम |
| `admin.password_hash` | खाली | `password_hash()` का आउटपुट; खाली **लॉगिन को पूरी तरह बंद** करता है |
| `admin.session_name` | `php_shield_admin` | सेशन कुकी नाम |
| `admin.session_timeout` | `3600` | निष्क्रियता टाइमआउट सेकंड में |
| `admin.cookie_samesite` | `Strict` | `Strict`, `Lax` या `None` |
| `admin.cookie_secure` | `null` | `null` तो `$_SERVER['HTTPS']` से तय होता है |
| `admin.login_limit` | `5` | रेट लिमिटर के ज़रिए प्रति IP प्रति विंडो लॉगिन प्रयास; लिमिटर त्रुटियों पर एडमिन पथ fail-closed है |
| `admin.login_window` | `300` | लॉगिन थ्रॉटल विंडो सेकंड में |
| `admin.totp_secret` | खाली | वैकल्पिक base32 TOTP सीक्रेट (RFC 6238, 30 सेकंड, 6 अंक) जो कम से कम 16 बाइट डिकोड करे; स्वीकृत टाइम-स्टेप एक बार उपयोग होते हैं |
| `admin.allowed_ips` | खाली | डैशबोर्ड IP allowlist; खाली होने पर बंद है और पैनल में चेतावनी दिखती है |
| `admin.reject_breached_passwords` | `false` | एडमिन लॉगिन पर वैकल्पिक Have I Been Pwned k-anonymity जाँच; `ext-curl` चाहिए और प्रदाता/कैश त्रुटियों पर fail open होती है |

डैशबोर्ड को पर्यावरण में `DB_HOST`, `DB_USER`, `DB_PASS` और `DB_NAME` भी चाहिए; `root` या खाली पासवर्ड पर कोई
फ़ॉलबैक नहीं है।

विफल एडमिन लॉगिन सर्वर-साइड `php_shield_admin_login_attempts` में गिने जाते हैं (कुंजी
`admin_login:<client IP>`, पाँच विफलता → पाँच मिनट लॉकआउट); डिफ़ेंस इन डेप्थ के रूप में सेशन लॉकआउट भी बना रहता है।
लिमिटर या लॉकआउट-स्टोर त्रुटि पर `authenticate()` चुपचाप fail open करने के बजाय लॉगिन अस्वीकार
करता है और गड़बड़ी लॉग करता है।

डैशबोर्ड और `tools/reputation-worker.php` `PHP_SHIELD_CONFIG` को तभी स्वीकार करते हैं जब उसका
`realpath()` प्रोजेक्ट रूट के अंदर हो या `PHP_SHIELD_CONFIG_DIR` द्वारा नामित ऑपरेटर-स्वीकृत डायरेक्टरी के अंदर हो। अमान्य
ओवरराइड लॉग होकर अस्वीकार किया जाता है (एडमिन: HTTP 500; worker: exit 2)। फ़ॉरवर्डिंग-हेडर नियमों के लिए
[रिवर्स प्रॉक्सी](09-Reverse-Proxies.hi.md) भी देखें।

## प्रोडक्शन जैसा कॉन्फ़िगरेशन

`../config/production.php` एक प्रीसेट है जिसमें `mode = block`, `auto_migrate = false`,
`admin.cookie_secure = true`, और पर्यावरण-चालित `trusted_proxies`, एडमिन हैश, TOTP सीक्रेट और
allowlist होते हैं:

```php
$config = require 'config/production.php';
```

बराबर रूप में, हाथ से:

```php
$config = require 'config/default.php';

$config['mode'] = 'block';
$config['auto_migrate'] = false;
$config['rate_limiter'] = 'redis';
$config['trusted_ips'] = ['10.20.0.0/24'];          // your own network, nothing else
$config['trusted_proxies'] = ['10.0.0.5'];          // exactly the proxies in front of PHP
$config['ip_reputation'] = array_merge($config['ip_reputation'], [
    'enabled' => true,
]);
$config['admin']['password_hash'] = getenv('PHP_SHIELD_ADMIN_HASH');
$config['admin']['totp_secret'] = getenv('PHP_SHIELD_ADMIN_TOTP_SECRET');
$config['admin']['allowed_ips'] = ['10.20.0.0/24'];
```

कुंजियाँ कभी फ़ाइल में नहीं रहतीं: `api_key_env` एक पर्यावरण चर का नाम देता है, और पासवर्ड हैश पर्यावरण या
डॉक्यूमेंट रूट के बाहर की फ़ाइल से आता है।
