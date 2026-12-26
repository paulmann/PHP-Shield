# अतिरिक्त सुरक्षा
[English](16-Additional-Protections.md) · [Русский](16-Additional-Protections.ru.md) · [Deutsch](16-Additional-Protections.de.md) · [Español](16-Additional-Protections.es.md) · [中文](16-Additional-Protections.zh.md) · **हिन्दी**

PHP 8.5.14+ आवश्यक है। ये परतें अनुरोध फ़ायरवॉल की पूरक हैं और जब तक नोट न किया हो, डिफ़ॉल्ट रूप से बंद हैं।

## GeoIP देश-ब्लॉकिंग

`GeoIp\CsvCountryResolver` `CIDR,ISO3166` पंक्तियों की UTF-8 CSV पढ़ता है (हेडर की अनुमति है; उदाहरण के लिए MaxMind GeoLite2 Country डेटा का normalized export) और IPv4 और IPv6 के लिए binary-search lookup करता है। Parsed रेंज path, mtime और size से in-process कैश होते हैं, इसलिए एक ही वर्कर पर बार-बार `ShieldFactory::create()` कॉल डेटाबेस को फिर से parse नहीं करतीं।

```php
$config['geoip'] = [
    'enabled' => true,
    'database_path' => '/etc/php-shield/geoip.csv',
    'blocked_countries' => ['RU'],
    'allowed_countries' => [], // when non-empty, only these countries pass
];
```

`Shield::inspect()` सक्रिय ब्लॉकों के बाद और क्रॉलर/फेल्ड-अटेम्प्ट जाँचों से पहले resolved देश की जाँच करता है। `monitor` मोड में घटना प्रति विंडो एक बार जर्नल होती है; `challenge` `403 challenge_required` लौटाता है; `block` `403 country_blocked` लौटाता है। अज्ञात पते और देश fail open होते हैं। CSV प्रारूप जानबूझकर सरल है और अनुरोध पथ पर कोई नेटवर्क lookup नहीं करता।

## FCrDNS क्रॉलर सत्यापन

`crawler_verification.enabled` दावा किए गए Googlebot, Bingbot, YandexBot, Baidu, DuckDuckBot, Applebot और सोशल preview क्रॉलर User-Agent को forward-confirmed reverse DNS से सत्यापित करता है। परिणाम प्रतिष्ठा कैश में `crawler_verification.cache_ttl` सेकंड तक कैश होते हैं। डिफ़ॉल्ट रूप से बंद, क्योंकि यह अनुरोध पथ में DNS lookup जोड़ता है।

## हस्ताक्षरित बाहरी नियम फ़ीड

`Detection\RuleFeed` Ed25519-हस्ताक्षरित JSON envelope उपयोग करता है:

```json
{
  "payload": "base64url(JSON payload)",
  "signature": "base64url(Ed25519 signature over payload bytes)"
}
```

Decoded पेलोड `{"rules":[{"name":"custom_rule","pattern":"/regex/i","category":"custom","score":80,"description":"..."}]}` है। नाम, PCRE पैटर्न, श्रेणियाँ, स्कोर (1–100), विवरण और `max_rules` सत्यापित होते हैं। अनुरोध पथ केवल `rule_feed.cache_file` पढ़ता और सत्यापित करता है; यह कभी नेटवर्क I/O नहीं करता। cache को cron से refresh कीजिए:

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

बिल्ट-इन नियमों से टकराने वाले नियम नाम अनदेखे किए जाते हैं। गुम या अमान्य cache त्रुटि लॉग करता है और बिल्ट-इन नियम सक्रिय छोड़ देता है (fail open)। सत्यापित नियम path, mtime और size से in-process कैश होते हैं; जब `rule_feed.enabled` true हो तो `sodium` एक्सटेंशन आवश्यक है और निर्माण के समय जाँचा जाता है।

## WebAuthn / passkeys

`Support\WebAuthn` ES256 और RS256 passkeys के लिए सर्वर-साइड verifier है। यह creation/authentication विकल्प बनाता है, registration attestation ऑब्जेक्ट (client data, RP ID hash, UP/AT फ़्लैग, credential ID, COSE key) को CBOR depth और payload-size सीमाओं के साथ सत्यापित करता है, और origin, challenge, signature तथा signature counter सहित assertions सत्यापित करता है।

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

Registration पर attestation statements सत्यापित नहीं होते; क्रेडेंशियल केवल प्रमाणित एडमिन क्रिया के बाद ही संग्रहीत कीजिए। अज्ञात credential IDs अस्वीकार कीजिए और प्रत्येक सफल assertion के बाद संग्रहीत signature counter अपडेट कीजिए।

## SSRF-pinned आउटबाउंड ट्रांसपोर्ट

`Ip\SsrfGuard` scheme (`http`/`https`), ports (80/443) सत्यापित करता है, credentials अस्वीकार करता है, hostnames resolve करता है और loopback, private, link-local, metadata, multicast तथा reserved IPv4/IPv6 रेंज अस्वीकार करता है। `CurlTransport` गंतव्य को एक बार resolve करता है और जाँचे गए public पतों को `CURLOPT_RESOLVE` से pin करता है, environment प्रॉक्सी बंद करता है, HTTPS आवश्यक करता है, redirects बंद करता है, हेडर नाम/मान सत्यापित करता है और TLS verification सक्षम करता है।

## पासवर्ड हेल्पर और लीक-पासवर्ड जाँच

`Support\PasswordPolicy` लंबाई, character classes, सामान्य-पासवर्ड और username जाँचें लागू करता है; `Support\PasswordHasher` Argon2id को प्राथमिकता देता है। `ThreatIntel\BreachedPasswordChecker` Have I Been Pwned k-anonymity range lookup करता है (प्रोसेस से केवल पाँच अक्षरों का SHA-1 prefix बाहर जाता है)। HIBP जाँच डिफ़ॉल्ट रूप से बंद है (`admin.reject_breached_passwords`) और प्रदाता या cache त्रुटियों पर fail open होती है, फिर भी उपलब्ध होने पर प्रदाता का उत्तर लौटाती है।

## मैलवेयर / webshell स्कैनर

`Scanner\MalwareScanner` PHP-परिवार की फ़ाइलों को read-only स्कैन करता है: webshell नाम, ओब्फ़स्केटेड `eval`, superglobal निष्पादन, upload writes और खतरनाक `preg_replace /e` पैटर्न; symlinks और 2 MB से बड़ी फ़ाइलें छोड़ दी जाती हैं।

```bash
php tools/malware-scan.php /var/www/app
php tools/malware-scan.php /var/www/app --json --ext=php,phtml --exclude=vendor
```

एक्ज़िट कोड: `0` कोई फ़ाइंडिंग नहीं, `1` फ़ाइंडिंग हैं, `2` उपयोग त्रुटि या अमान्य पथ। यह सिग्नेचर-आधारित परत है, फ़ाइल integrity monitoring या incident response का विकल्प नहीं।

## कैनोनिकल `whitelisted_paths`

Whitelisted पथ केवल exact या `*` wildcard मैच के लिए पेलोड और हेडर स्कैनिंग छोड़ते हैं, जबकि रेट लिमिट, ब्लॉक, GeoIP, क्रॉलर सत्यापन और प्रतिष्ठा अभी भी चलते हैं। Matching जानबूझकर सख्त है: एनकोडेड (`%`), dot-segment (`..`), दोहराए गए स्लैश, backslash, control-character और non-origin-form URI कभी whitelist नहीं होते और स्कैन होते रहते हैं।
