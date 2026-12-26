# आर्किटेक्चर
[English](13-Architecture.md) · [Русский](13-Architecture.ru.md) · [Deutsch](13-Architecture.de.md) · [Español](13-Architecture.es.md) · [中文](13-Architecture.zh.md) · **हिन्दी**

## चार परतें, प्रत्येक के काम वाली दो क्लास

```text
src/
├── ShieldFactory.php              ← wiring from configuration
├── Middleware/
│   ├── Shield.php                 ← decision: inspect() / isRequestAllowed()
│   └── SecurityMiddleware.php     ← state: blocks, incidents, counters, cleanup
├── Detection/                     ← rules + registry
├── ThreatIntel/                   ← AbuseIPDB.com / .ru, cache, circuit breaker
├── Ip/                            ← safe client IP resolution, CIDR, SSRF, FCrDNS
├── GeoIp/                         ← GeoIP country resolver
├── Scanner/                       ← read-only malware scanner
├── RateLimiting/                  ← database + Redis limiters
├── Storage/                       ← block store interfaces + MySQL
├── Admin/                         ← dashboard logic, sessions, CSRF
├── Support/                       ← typed config, redaction, headers
└── Exception/
```

| परत | क्लास | ज़िम्मेदार | नहीं करना चाहिए |
|---|---|---|---|
| निर्णय | `Middleware\Shield` | रेट लिमिट, पेलोड और हेडर स्कैनिंग, प्रतिष्ठा, अंतिम फ़ैसला | सीधे स्टोरेज में लिखना |
| स्टेट | `Middleware\SecurityMiddleware` | ब्लॉक, इंसिडेंट जर्नल, फेल्ड-अटेम्प्ट काउंटर, cleanup, आँकड़े | कुछ भी डिटेक्ट करना |
| डिटेक्शन | `Detection\*` | मान को स्कोर देना, प्रति चिंता एक नियम | स्टोरेज के बारे में जानना |
| ज्ञान (Knowledge) | `ThreatIntel\*` | प्रदाता का उत्तर, कैश, सर्किट ब्रेकर | अनुरोध ब्लॉक करना |

```mermaid
flowchart LR
    APP["Application code"] --> SH["Shield: the decision"]
    SH --> DET["Detection rules: 14 rules and the registry"]
    SH --> TI["ReputationChecker: providers, cache, quota, breaker"]
    SH --> RL["RateLimiter: database or Redis"]
    SH --> SM["SecurityMiddleware: the state"]
    SM --> BS["MysqlBlockStore"]
    SM --> STATS["incidents, counters, cleanup, statistics"]
    BS --> DB["php_shield_* tables"]
    RL --> DB
    TI --> DB
```

## संरचना के पीछे के निर्णय

| ADR | निर्णय | परिणाम |
|---|---|---|
| [001](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md) | हर डिटेक्शन श्रेणी `RuleInterface` लागू करने वाली क्लास है, जिसे `RuleFactory` बनाता है | नियम अलग-अलग टेस्ट किए जा सकते हैं, प्रोजेक्ट फ़ोर्क किए बिना अपने नियम रजिस्टर करते हैं |
| 002 | स्कोर जुड़ते रहते हैं, केवल `block_threshold` से ऊपर का कुल स्कोर ब्लॉक करता है | कोई भी regex किसी ग्राहक को हमेशा के लिए बैन नहीं कर सकता; परमानेंट ब्लॉक ऑपरेटर की कार्रवाई है |
| 003 | forwarded हेडर दाएँ से बाएँ पढ़े जाते हैं, केवल `trusted_proxies` से | क्लाइंट द्वारा चुना गया पता नहीं, चुपचाप बायपास नहीं |
| 004 | `BlockStoreInterface` और `RateLimiterInterface` ही एकमात्र स्टोरेज कॉन्ट्रैक्ट हैं | MySQL एक कार्यान्वयन है; टेस्ट को किसी सेवा की ज़रूरत नहीं |
| 005 | डिटेक्शन और स्टेट अलग क्लास हैं | प्रत्येक का एक ही सत्य-स्रोत; स्टेट API लॉगिन हैंडलर या CLI से काम करता है |
| 006 | इंफ्रास्ट्रक्चर विफलताएँ fail open होती हैं और लॉग होती हैं | डेटाबेस या API का बंद होना साइट का आउटेज नहीं है |
| 007 | दोनों AbuseIPDB समुदायों के लिए एक ही client | `.com`, `.ru` या दोनों, कॉन्फ़िगर किए गए क्रम में, कॉन्ट्रैक्ट टेस्ट से सत्यापित |
| 008 | कैश, quota विंडो और सर्किट ब्रेकर `/check` के आगे बैठते हैं | एक burst पर एक ही query खर्च होती है, टूटा प्रदाता कुछ भी खर्च नहीं कराता |
| 009 | हर expiry SQL में गणना की जाती है | लाइब्रेरी टाइम-ज़ोन से स्वतंत्र है; संग्रहीत तुलनाओं में `date()` वर्जित है |

विकल्पों और अस्वीकृत विकल्पों सहित पूरा पाठ [docs/adr.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/adr.md) में है।

## अनुरोध प्रवाह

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
    JOURNAL1 --> SCAN["payload scan: 14 rules over GET, POST, REQUEST_URI"]
    SCORED -->|below, no data or outage| SCAN
    SCAN --> FINDING{"score"}
    FINDING -->|block mode, threshold reached| BLOCK4["journal + block"]
    BLOCK4 --> DENY403D["403 threat_detected"]
    FINDING -->|challenge mode, threshold reached| DENY403E["403 challenge_required"]
    FINDING -->|suspicious| JOURNAL2["journal once per 10 min"]
    JOURNAL2 --> HEADERS["header scan: User-Agent"]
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

क्रम ही डिज़ाइन है: सस्ती जाँच पहले, नेटवर्क अंत में, और भरोसेमंद पता कोई भी काम होने से पहले बाहर निकल जाता है।

## विस्तार बिंदु

| आप चाहते हैं | लागू कीजिए | इसे जोड़िए |
|---|---|---|
| एक डिटेक्शन नियम | `Detection\AbstractRule` | `RuleFactory::register()`, फिर `enabled_rules` |
| एक प्रतिष्ठा प्रदाता | `ThreatIntel\ReputationProviderInterface` | `ShieldFactory::buildProviders()` |
| एक स्टोरेज बैकएंड | `Storage\BlockStoreInterface` (+ वैकल्पिक क्षमता interface) | `ShieldFactory::createWithComponents()` |
| एक रेट लिमिटर | `RateLimiting\RateLimiterInterface` | `ShieldFactory::createWithComponents()` |
| एक अलग क्लाइंट IP नीति | `Ip\IpResolver` | `createWithComponents(..., ipResolver: ...)` |
| एक GeoIP प्रदाता | `GeoIp\CountryResolverInterface` | `Shield` / `createWithComponents(..., countryResolver: ...)` |

## जो जानबूझकर नहीं है

- प्लगइन, इवेंट और कंटेनर: यह लाइब्रेरी किसी और के अनुरोध पथ के अंदर चलती है और अनुमानित रहनी चाहिए;
- क्यू या बैकग्राउंड वर्कर: cleanup एक शेड्यूल किया गया कॉल है, डेमन नहीं;
- अपने आप के लिए दूसरा स्टोरेज इंजन: MySQL और Redis उन डिप्लॉयमेंट आकारों को कवर करते हैं जिन पर यह प्रोजेक्ट लक्षित है, और interfaces बाकी काम एप्लिकेशन के लिए छोड़ देते हैं।
