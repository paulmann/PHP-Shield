# शुरुआत करें
[English](01-Getting-Started.md) · [Русский](01-Getting-Started.ru.md) · [Deutsch](01-Getting-Started.de.md) · [Español](01-Getting-Started.es.md) · [中文](01-Getting-Started.zh.md) · **हिन्दी**

## आवश्यकताएँ

| आवश्यकता | क्यों |
|---|---|
| PHP 8.5.14+ | PHP 8.5.14 आवश्यक; CI PHP 8.5.14 पर चलता है |
| `ext-json` | पेलोड स्कैनिंग, इंसिडेंट कॉन्टेक्स्ट, डैशबोर्ड प्रतिक्रियाएँ |
| `ext-mbstring` | मल्टीबाइट-सुरक्षित पेलोड जाँच |
| `ext-mysqli` (वैकल्पिक) | MySQL ब्लॉक स्टोर, डेटाबेस रेट लिमिटर, डैशबोर्ड |
| `ext-redis` (वैकल्पिक) | समवर्ती ट्रैफ़िक के लिए Redis रेट लिमिटर |
| `ext-curl` (वैकल्पिक) | AbuseIPDB.com / AbuseIPDB.ru प्रतिष्ठा और Have I Been Pwned लीक पासवर्ड lookup |

## इंस्टॉल

```bash
composer require paulmann/php-shield
```

MySQL नहीं है? शील्ड को कंपोनेंट्स से बनाइए और अपना `BlockStoreInterface` तथा
`RateLimiterInterface` दीजिए — डिटेक्शन, हेडर और आँकड़े डेटाबेस के बिना भी काम करते रहेंगे:

```php
$shield = ShieldFactory::createWithComponents($blockStore, $myRateLimiter, $config);
```

## पहला अनुरोध

```php
<?php
require 'vendor/autoload.php';

use Deynekin\PhpShield\ShieldFactory;

$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';              // journal everything, block nothing

$mysqli = new mysqli('127.0.0.1', 'user', 'pass', 'dbname');
$shield = ShieldFactory::create($config, $mysqli);

$decision = $shield->inspect(array_merge($_GET, $_POST), $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');

if ($decision['blocked']) {
    http_response_code($decision['status']);
    header('Content-Type: application/json');
    exit(json_encode(['error' => $decision['reason'], 'detail' => $decision['detail']]));
}

// Application logic continues...
```

इसे कुछ दिनों तक ऐसे ही चलाइए। कुछ भी ब्लॉक नहीं होता, हर संदिग्ध चीज़ नियम के नाम, स्कोर और फ़ील्ड
के साथ `php_shield_incidents` में दर्ज होती है। वही टेबल आपकी ट्यूनिंग का इनपुट है।

## निर्णय ऐरे

| कुंजी | प्रकार | अर्थ |
|---|---|---|
| `blocked` | bool | क्या अनुरोध आगे बढ़ सकता है |
| `status` | int | भेजने के लिए HTTP स्टेटस (403, 429 या 200) |
| `reason` | string | मशीन-पठनीय कोड, नीचे देखें |
| `detail` | string | मानव-पठनीय व्याख्या, लॉग के लिए सुरक्षित |
| `score` | int | फ़ाइंडिंग्स का संचित स्कोर |
| `findings` | string[] | नियमों के नाम, या `ip_reputation:<provider>` |

कारण: `ip_blocked`, `too_many_failures`, `rate_limited`, `ip_reputation`, `threat_detected`,
`challenge_required`, `suspicious_user_agent`, `spoofed_crawler`, `country_blocked`.

`isRequestAllowed()` उसी निर्णय को boolean में सिमटाकर लौटाता है।

## जाँचों का क्रम

क्रम निश्चित और जानबूझकर तय है — सस्ती जाँच कभी महँगी जाँच के बाद नहीं चलती:

1. मास्टर स्विच `enabled` → अनुमति;
2. भरोसेमंद पता → अनुमति, कभी ब्लॉक नहीं, कभी गिना नहीं जाता;
3. सक्रिय ब्लॉक → 403 `ip_blocked` से मना;
4. GeoIP देश नीति (सक्षम होने पर) → 403 `country_blocked` से मना या चुनौती;
5. क्रॉलर सत्यापन (सक्षम होने पर) → 403 `spoofed_crawler` से मना या चुनौती;
6. `max_failed_attempts` से अधिक विफल-प्रयास काउंटर → एक बार ब्लॉक, 403 से मना;
7. रेट लिमिट → 429 `rate_limited` से मना (`monitor` में जर्नल);
8. IP प्रतिष्ठा → ब्लॉक, जर्नल या अनदेखा;
9. `whitelisted_paths` (सख्त canonical पाथ) → चरण 10–11 छोड़ें;
10. पेलोड स्कैन (GET, POST, `REQUEST_URI`) → स्कोर, जर्नल, ब्लॉक, अनुमति;
11. हेडर स्कैन (User-Agent) → जर्नल या ब्लॉक;
12. अनुमति।

## स्टेट कहाँ जाता है

MySQL के साथ टेबल पहले उपयोग पर बनती हैं (`auto_migrate`)। प्रोडक्शन में एक बार
`../migrations/schema.sql` लगाइए और `auto_migrate` को `false` कर दीजिए, ताकि अनुरोध पथ पर कोई DDL
न चले। टेबल सूची और रखरखाव SQL: [स्टेट और स्टोरेज](06-State-and-Storage.hi.md)।

## अगले कदम

1. [कॉन्फ़िगरेशन संदर्भ](02-Configuration.hi.md) पढ़िए और `trusted_ips` तथा `trusted_proxies` सेट कीजिए।
2. [डिटेक्शन नियम](03-Detection-Rules.hi.md) से ट्यून कीजिए।
3. प्रतिष्ठा जोड़िए: [IP प्रतिष्ठा](04-IP-Reputation.hi.md)।
4. जानबूझकर मोड बदलिए: [मोड और ब्लॉक अवधि](05-Modes-and-Blocks.hi.md)।
5. प्रोडक्शन से पहले: [प्रोडक्शन चेकलिस्ट](10-Production-Checklist.hi.md)।
