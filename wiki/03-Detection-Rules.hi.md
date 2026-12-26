# डिटेक्शन नियम
[English](03-Detection-Rules.md) · [Русский](03-Detection-Rules.ru.md) · [Deutsch](03-Detection-Rules.de.md) · [Español](03-Detection-Rules.es.md) · [中文](03-Detection-Rules.zh.md) · **हिन्दी**

## चौदह अंतर्निहित नियम

| नियम | श्रेणी | स्कोर | क्या पकड़ता है |
|---|---|---|---|
| `sql_injection` | इंजेक्शन | 50 `UNION SELECT`, 80 `DROP TABLE`, 60 `SLEEP(`, 70 `WAITFOR`, 30 टॉटोलॉजी, 25 ओब्फ़स्केशन | स्टैक्ड क्वेरी, समय-आधारित प्रोब, `' OR 1=1`, `/**/` और `/*!50000*/` कमेंट, `CHAR()`/`CONCAT()`/`0x`, `INFORMATION_SCHEMA`, `INTO OUTFILE` |
| `xss` | xss | 90 `<script`, 80 खतरनाक एट्रिब्यूट URI, 75 `data:text/html`, 60 इवेंट हैंडलर, 65 `eval(` | स्क्रिप्ट इंजेक्शन, `on*=` हैंडलर, `javascript:`/`data:` URI, `srcdoc`, `document.cookie` |
| `command_injection` | इंजेक्शन | 85 `system(`/शेल को शेल पाइप, 75 सेपरेटर/`powershell -c`, 70 `$()`/पाथ, 60 बैकटिक कमांड | शेल मेटाकैरेक्टर, न्यूलाइन, `$()`, `${IFS}`, पाइप, Windows शेल |
| `path_traversal` | पाथ | 95 `/etc/shadow`, 90 `/etc/passwd`, 70 `../etc`/एनकोडेड, 60 बार-बार `../` | डायरेक्टरी एस्केप, संवेदनशील फ़ाइल प्रोब, `....//`, एनकोडेड ट्रैवर्सल, `.htaccess` |
| `file_inclusion` | इन्क्लूज़न | 90 `expect://`, 85 `php://filter`/`phar://`, 80 रिमोट इन्क्लूड, 75 `php://input`/`zip://`, 70 अन्य रैपर | रैपर का दुरुपयोग, RFI, `data://`, `glob://`, `file://` |
| `suspicious_header` | हेडर | 70 sqlmap/nikto/nmap/nuclei/ffuf, 60 masscan/zgrab/gobuster/wpscan | स्कैनर User-Agent |
| `xxe` | इंजेक्शन | 75 `<!ENTITY`/`SYSTEM "file://…"`, 65 `<!DOCTYPE … [` | XML external entity पेलोड |
| `ssti` | इंजेक्शन | 75 `__class__`/`__mro__` चेन, 65 टेम्पलेट कॉन्टेक्स्ट ऑब्जेक्ट, 60 `{% include %}` | सर्वर-साइड टेम्पलेट इंजेक्शन |
| `nosql_injection` | इंजेक्शन | 55 JSON ऑपरेटर पेलोड, 45 `$ne`/`$where`/`$regex` | NoSQL/MongoDB ऑपरेटर इंजेक्शन |
| `deserialization` | इंजेक्शन | 80 PHP सीरियलाइज़्ड ऑब्जेक्ट, 75 Java स्ट्रीम/gadget क्लास | असुरक्षित डीसीरियलाइज़ेशन |
| `webshell` | webshell | 85 webshell नाम/`eval(base64_decode())`, 70 सुपरग्लोबल एक्ज़ीक्यूशन | webshell/बैकडोर पेलोड |
| `header_injection` | हेडर | 70 `%0d%0a` + हेडर नाम, 55 CRLF जोड़े | HTTP हेडर स्प्लिटिंग |
| `ssrf` | ssrf | 75 cloud metadata, 65 प्राइवेट-नेटवर्क URL/प्रोटोकॉल | SSRF और metadata प्रोब |
| `probe_path` | probe | 60 `/.env`/`/.git/`/डंप, 50 एडमिन कंसोल, 25 WordPress प्रोब | स्कैनर पाथ प्रोबिंग |

मान जैसे मिले वैसे और तीन डिकोडिंग दौर तक (URL डिकोडिंग, `stripslashes`,
HTML एंटिटी और NUL हटाना) जाँचे जाते हैं, इसलिए `%253Cscript%253E` और `&lt;script&gt;` भी पकड़े जाते हैं। पैरामीटर
नाम, रॉ `REQUEST_URI`, रॉ बॉडी/JSON (अधिकतम `max_body_scan_bytes`) और `scan_headers` में सूचीबद्ध
हेडर भी स्कैन होते हैं, इसलिए `Referer`, `Cookie` या JSON API बॉडी में मौजूद पेलोड भी दिखता है। प्रति नियम और प्रति फ़ील्ड
एक ही फ़ाइंडिंग दर्ज होती है, इसलिए दो बार एनकोड किया पेलोड अपना स्कोर नहीं बढ़ा सकता।

## स्कोरिंग मॉडल

- एक नियम प्रति मान पहला मेल खाने वाला पैटर्न, उसके स्कोर और विवरण के साथ लौटाता है;
- अलग-अलग नियमों और अलग-अलग फ़ील्ड के स्कोर जोड़े जाते हैं;
- प्रति नियम प्रति फ़ील्ड एक फ़ाइंडिंग दर्ज होती है, इसलिए पेलोड दो बार एनकोड करने से स्कोर दोगुना नहीं होता;
- योग की तुलना `block` मोड में `block_threshold` (डिफ़ॉल्ट 50) से और `challenge` मोड में
  `challenge_threshold` (30) से होती है;
- `suspicious_threshold` (20) या उससे ऊपर की हर चीज़ हर 10 मिनट में एक बार जर्नल होती है और अकेले से कभी
  ब्लॉक नहीं होती; बार-बार आने वाली monitor/flag फ़ाइंडिंग `incident_throttle_seconds` से थ्रॉटल होती हैं।

पेलोड-नियम स्कोर जुड़ते हैं, और उच्च-विश्वसनीयता वाले नियम अकेले `block_threshold` पार कर सकते हैं; एक अकेली
फ़ाइंडिंग कभी परमानेंट ब्लॉक नहीं करती। परमानेंट ब्लॉक ऑपरेटर का फ़ैसला बने रहते हैं। देश-ब्लॉकिंग, हस्ताक्षरित फ़ीड और स्कैनर के लिए
[अतिरिक्त सुरक्षा](16-Additional-Protections.hi.md) देखें।

## ट्यूनिंग के लिए जर्नल पढ़ना

```sql
SELECT incident_type, severity, COUNT(*) AS hits
FROM php_shield_incidents
WHERE occurred_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
GROUP BY incident_type, severity
ORDER BY hits DESC;
```

फिर:

1. शोर पैदा करने वाला एंडपॉइंट खोजिए (`context` में एंडपॉइंट और फ़ील्ड होते हैं);
2. उस नियम का स्कोर घटाइए, या उसे बंद कीजिए: `rules.<name>.enabled = false`;
3. `block_threshold` को अंधाधुंध कभी न बढ़ाइए — यह शोर के साथ असली हमलों को भी छिपा देता है।

## जानने योग्य फ़ॉल्स पॉज़िटिव

| मामला | क्या होता है | ठीक कैसे करें |
|---|---|---|
| कोई सुरक्षा साइट `' UNION SELECT` वाली abuse report स्वीकार करती है | `sql_injection` ऊँचा स्कोर देता है, `block` मोड में अनुरोध ब्लॉक हो जाता है | उस एंडपॉइंट को `monitor` मोड में चलाइए, या उसके लिए नियम बंद कीजिए |
| कोई CMS एडिटर `onclick=` वाला HTML पोस्ट करता है | `xss` वैध कंटेंट पर आग उगलता है | ऑथेंटिकेटेड एडिटर एंडपॉइंट के लिए `xss` बंद कीजिए, बाकी जगह चालू रखिए |
| कोई फ़ाइल मैनेजर वैध पाथ में `../` भेजता है | `path_traversal` सक्रिय होता है | शील्ड से पहले पाथ सामान्यीकृत कीजिए, या canonical `whitelisted_paths` एंट्री इस्तेमाल कीजिए |
| कोई मॉनिटरिंग रोबोट स्कैनर जैसा User-Agent इस्तेमाल करता है | `suspicious_header` सक्रिय होता है | नियम को कमज़ोर करने के बजाय पता `trusted_ips` में जोड़िए |

प्रति एंडपॉइंट ट्यूनिंग अलग एंडपॉइंट नाम और उसके लिए नियम बंद करने वाले कॉन्फ़िगरेशन के साथ
`inspect()` कॉल करके की जाती है, या अपने तरीके से स्कोर देकर `block_threshold` से तुलना करके।

## कस्टम नियम लिखना

```php
use Deynekin\PhpShield\Detection\AbstractRule;

final class MyRule extends AbstractRule
{
    public function getName(): string { return 'my_rule'; }
    public function getCategory(): string { return 'custom'; }

    public function check(string $value, string $fieldName): array
    {
        return $this->match('/evil/i', $value, $fieldName, 45, 'Custom evil pattern');
    }
}
```

इसे रजिस्टर कीजिए, फिर सक्षम कीजिए:

```php
use Deynekin\PhpShield\Detection\RuleFactory;

RuleFactory::register('my_rule', MyRule::class);

$config['enabled_rules'][] = 'my_rule';
```

नियम जोड़ने वाले pull request की आवश्यकताएँ:

1. `src/Detection/` में `AbstractRule` को एक्सटेंड करती नई क्लास;
2. `getName()`, `getCategory()`, `check()` का `$this->match(...)` के साथ कार्यान्वयन;
3. `RuleFactory::RULE_MAP` में रजिस्ट्रेशन, साथ ही `enabled_rules` में नाम **केवल तब** जब नियम
   डिफ़ॉल्ट रूप से सुरक्षित हो;
4. **पॉज़िटिव और नेगेटिव** परीक्षण — नेगेटिव केस बिना नियम अस्वीकार किया जाता है;
5. `README.md` (सभी छह भाषाओं) और इस पृष्ठ में नियम तालिका अपडेट कीजिए।

पैटर्न रूढ़िवादी रखिए। सुरक्षा लाइब्रेरी में फ़ॉल्स पॉज़िटिव ग्राहक आउटेज है; फ़ॉल्स नेगेटिव के लिए
ही अगली परत मौजूद है।
