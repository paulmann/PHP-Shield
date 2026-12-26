# PHP Shield
[English](Home.md) · [Русский](Home.ru.md) · [Deutsch](Home.de.md) · [Español](Home.es.md) · [中文](Home.zh.md) · **हिन्दी**

![PHP Shield](https://raw.githubusercontent.com/paulmann/PHP-Shield/main/assets/social-preview.png)

**PHP के लिए मॉड्यूलर रिक्वेस्ट फ़ायरवॉल**: लोकल थ्रेट डिटेक्शन, IPv4/IPv6 प्रतिष्ठा (AbuseIPDB.com
और AbuseIPDB.ru), रेट लिमिटिंग, गंभीरता के आधार पर अवधि वाला IP ब्लॉकिंग, एक इंसिडेंट जर्नल और
एक एडमिन डैशबोर्ड।

एक ही एंट्री पॉइंट, `Deynekin\PhpShield\Middleware\Shield::inspect()`, एक ही सवाल का जवाब देता है: **क्या
यह अनुरोध आगे बढ़ सकता है, और अगर नहीं, तो क्यों?**

## यह क्या है

| परत | क्लास | ज़िम्मेदारी |
|---|---|---|
| निर्णय | `Middleware\Shield` | रेट लिमिट, पेलोड और हेडर स्कैनिंग, IP प्रतिष्ठा, अंतिम फ़ैसला |
| स्टेट | `Middleware\SecurityMiddleware` | ब्लॉक, इंसिडेंट जर्नल, विफल-प्रयास काउंटर, क्लीनअप, आँकड़े |
| डिटेक्शन | `Detection\*` | प्लगेबल नियम जो पेलोड को स्कोर देते हैं |
| ज्ञान | `ThreatIntel\*` | AbuseIPDB.com / AbuseIPDB.ru प्रतिष्ठा, कैश और सर्किट ब्रेकर के साथ |

दो नीति नियम हर निर्णय को आकार देते हैं:

- **एक अकेली फ़ाइंडिंग कभी किसी को परमानेंट बैन नहीं करती।** स्कोर जुड़ते रहते हैं और केवल
  `block_threshold` से ऊपर का कुल स्कोर ब्लॉक करता है। परमानेंट ब्लॉक ऑपरेटर का फ़ैसला होता है,
  कभी रेगुलर एक्सप्रेशन का नहीं।
- **इंफ्रास्ट्रक्चर की गड़बड़ी पर कुछ भी fail-closed नहीं होता।** डेटाबेस, Redis या API का बंद होना
  "डेटा नहीं है" है, "मना कर दो" नहीं।

## अनुरोध पर निर्णय कैसे होता है

`inspect()` परतों को एक निश्चित क्रम में देखता है: सस्ती जाँच पहले, नेटवर्क सबसे अंत में, और भरोसेमंद
पता किसी भी काम से पहले बाहर निकल जाता है। हर शाखा अंत में वही निर्णय ऐरे देती है, ताकि कॉलर
एक ही आकार पढ़े, चाहे अनुरोध खारिज हुआ हो या अनुमति दी गई हो।

```mermaid
flowchart TD
    REQ(["HTTP request"]) --> INSPECT["Shield::inspect()"]
    INSPECT --> ENABLED{"enabled?"}
    ENABLED -->|no| ALLOW(["allow"])
    ENABLED -->|yes| TRUSTED{"client IP in trusted_ips?"}
    TRUSTED -->|yes, never counted| ALLOW
    TRUSTED -->|no| BLOCKED{"address blocked?"}
    BLOCKED -->|yes| DENY403["403 ip_blocked"]
    BLOCKED -->|no| FAILS{"failed attempts at limit?"}
    FAILS -->|yes| BLOCK1["block once"]
    BLOCK1 --> DENY403B["403 too_many_failures"]
    FAILS -->|no| RATE{"rate limit exceeded?"}
    RATE -->|yes| BLOCK2["block 300 s"]
    BLOCK2 --> DENY429["429 rate_limited"]
    RATE -->|no| REPUTATION["IP reputation: cache, provider fallback, breaker"]
    REPUTATION --> SCORED{"abuse score"}
    SCORED -->|block_score and above| BLOCK3["block + incident"]
    BLOCK3 --> DENY403C["403 ip_reputation"]
    SCORED -->|flag_score and above| JOURNAL1["journal only"]
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI, raw body/JSON, headers"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent + scan_headers"]
    FINDING -->|clean| HEADERS
    HEADERS -->|scanner| JOURNAL3["journal or block"]
    HEADERS -->|clean| ALLOW
    JOURNAL3 --> ALLOW
    ALLOW --> DECISION["decision array: blocked, status, reason, detail, score, findings"]
    DENY403 --> DECISION
    DENY403B --> DECISION
    DENY429 --> DECISION
    DENY403C --> DECISION
    DENY403D --> DECISION
    DENY403E --> DECISION
    DECISION --> APP(["application or error response"])
    classDef allow fill:#d3f9d8,stroke:#2f9e44,color:#000000
    classDef deny fill:#ffe3e3,stroke:#c92a2a,color:#000000
    classDef step fill:#e7f5ff,stroke:#1c7ed6,color:#000000
    class ALLOW,APP allow
    class DENY403,DENY403B,DENY429,DENY403C,DENY403D,DENY403E deny
    class INSPECT,SCAN,DECISION step
```

मोड की शाखाएँ स्कोर के पास हैं, सबसे ऊपर नहीं: `monitor` और `challenge` किसी निष्कर्ष पर प्रतिक्रिया
बदलते हैं, जाँचों का क्रम नहीं। क्रम स्वयं [शुरुआत करें](01-Getting-Started.hi.md) में सूचीबद्ध है।

## यह क्या नहीं है

यह prepared statements, आउटपुट एस्केपिंग, CSP, ऑथेंटिकेशन या सेशन सुरक्षा का विकल्प नहीं है। यह
समय और दृश्यता देता है; एप्लिकेशन के दोष ठीक नहीं करता।

## इंस्टॉल

```bash
composer require paulmann/php-shield
```

```php
$config = require 'vendor/paulmann/php-shield/config/default.php';
$config['mode'] = 'monitor';                 // start safe
$shield = ShieldFactory::create($config, new mysqli($host, $user, $pass, $db));

$decision = $shield->inspect($_GET + $_POST, $_SERVER, $_SERVER['REQUEST_URI'] ?? '/');
```

## आगे कहाँ जाएँ

| अगर आप चाहते हैं… | पढ़ें |
|---|---|
| इसे इंस्टॉल करें और पहला निर्णय पाएँ | [शुरुआत करें](01-Getting-Started.hi.md) |
| जानें कि हर कॉन्फ़िगरेशन कुंजी क्या करती है | [कॉन्फ़िगरेशन संदर्भ](02-Configuration.hi.md) |
| डिटेक्शन समझें या ट्यून करें | [डिटेक्शन नियम](03-Detection-Rules.hi.md) |
| GeoIP देश-ब्लॉकिंग, पासकी, हस्ताक्षरित नियम फ़ीड या मैलवेयर स्कैनर का उपयोग करें | [अतिरिक्त सुरक्षा](16-Additional-Protections.hi.md) |
| AbuseIPDB प्रतिष्ठा चालू करें | [IP प्रतिष्ठा](04-IP-Reputation.hi.md) |
| मोड और ब्लॉक अवधि समझें | [मोड और ब्लॉक अवधि](05-Modes-and-Blocks.hi.md) |
| ब्लॉक, इंसिडेंट और काउंटर के साथ काम करें | [स्टेट और स्टोरेज](06-State-and-Storage.hi.md) |
| रेट लिमिटर चुनें | [रेट लिमिटिंग](07-Rate-Limiting.hi.md) |
| एडमिन डैशबोर्ड सुरक्षित करें | [एडमिन डैशबोर्ड](08-Admin-Dashboard.hi.md) |
| nginx, Cloudflare या लोड बैलेंसर के पीछे चलाएँ | [रिवर्स प्रॉक्सी और क्लाइंट IP](09-Reverse-Proxies.hi.md) |
| प्रोडक्शन में डिप्लॉय करें | [प्रोडक्शन चेकलिस्ट](10-Production-Checklist.hi.md) |
| कुछ अजीब व्यवहार ठीक करें | [समस्या-निवारण](11-Troubleshooting.hi.md) |
| SecurityMiddleware 1.x से माइग्रेट करें | [अपग्रेड](12-Upgrading.hi.md) |
| डिज़ाइन समझें | [आर्किटेक्चर](13-Architecture.hi.md) |
| जानें कि सुरक्षा समीक्षा में क्या मिला | [सुरक्षा](14-Security.hi.md) |
| परीक्षण और विश्लेषण चलाएँ | [विकास](15-Development.hi.md) |

## आवश्यकताएँ

- PHP 8.5.14+, `ext-json`, `ext-mbstring`
- वैकल्पिक: `ext-mysqli` (MySQL स्टोरेज और डैशबोर्ड), `ext-redis` (Redis रेट लिमिटर),
  `ext-curl` (प्रतिष्ठा और लीक पासवर्ड lookup)

## अन्यत्र

- [रिपॉज़िटरी](https://github.com/paulmann/PHP-Shield) — छह भाषाओं में README:
  [English](https://github.com/paulmann/PHP-Shield/blob/main/README.md),
  [Русский](https://github.com/paulmann/PHP-Shield/blob/main/README.ru.md),
  [Deutsch](https://github.com/paulmann/PHP-Shield/blob/main/README.de.md),
  [Español](https://github.com/paulmann/PHP-Shield/blob/main/README.es.md),
  [中文](https://github.com/paulmann/PHP-Shield/blob/main/README.zh.md),
  [हिन्दी](https://github.com/paulmann/PHP-Shield/blob/main/README.hi.md)
- [Architecture decision records](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md)
- [Security review](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md)
- [Reporting a vulnerability](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)

## लाइसेंस

MIT.
