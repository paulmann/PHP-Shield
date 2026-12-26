# विकास
[English](15-Development.md) · [Русский](15-Development.ru.md) · [Deutsch](15-Development.de.md) · [Español](15-Development.es.md) · [中文](15-Development.zh.md) · **हिन्दी**

## लोकल सेटअप

```bash
git clone https://github.com/paulmann/PHP-Shield.git
cd PHP-Shield
composer install
composer test          # PHPUnit, no services required
composer phpstan       # level max
composer cs-check      # coding standard, dry run
composer cs-fix        # apply it
```

PHP 8.5.14+ आवश्यक है। रिलीज़ से पहले PHP 8.5.14 पर सुइट चलाइए।

## चार गेट

| गेट | कमांड | क्या साबित करता है |
|---|---|---|
| यूनिट टेस्ट | `composer test` | 296 टेस्ट, 816 assertions, कोई डेटाबेस नहीं |
| स्टैटिक विश्लेषण | `composer phpstan` | level max, शून्य त्रुटियाँ, `src` जिसमें `Admin` शामिल |
| कोडिंग स्टैंडर्ड | `composer cs-check` | एक ही स्टाइल, कोई बहस नहीं |
| सिंटैक्स | हर फ़ाइल पर `php -l` | merge से कुछ टूटा नहीं |

CI (`.github/workflows/ci.yml`) PHP 8.5.14 पर पहले तीन चलाता है, साथ में `composer validate --strict` और हर PHP फ़ाइल का सिंटैक्स चेक। मैलवेयर स्कैनर CLI `php tools/malware-scan.php <path>` है (read-only); हस्ताक्षरित नियम फ़ीड `php tools/rules-feed.php` से refresh होता है। नए टेस्ट GeoIP CSV lookup (अनुरोध-पथ cache reuse सहित), हस्ताक्षरित rule-feed सत्यापन/कैशिंग, WebAuthn ES256 registration/assertion सीमाएँ, whitelisted-path कैनोनिकलीकरण, आउटबाउंड-ट्रांसपोर्ट हार्डनिंग, एडमिन प्रमाणीकरण क्रम, रीडायरेक्ट sanitisation, ReDoS सीमाएँ, सख्त nested config प्रकार, NUL-सुरक्षित मैलवेयर स्कैनिंग और IP-रेंज कैनोनिकलीकरण कवर करते हैं।

## इंटीग्रेशन जाँच

इन्हें सेवाओं की ज़रूरत होती है और ये जानबूझकर चलाई जाती हैं, हर commit पर नहीं:

```bash
# real MySQL: creates its own tables in the given database, never drops a database
MYSQL_PWD=... php -d extension=mysqli tools/db-selftest.php php_shield_test

# one live reputation lookup (costs quota, prints the raw answer and the parsed value)
ABUSEIPDB_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8
ABUSEIPDB_RU_API_KEY=... php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/db-selftest.php` अस्थायी और परमानेंट ब्लॉक, गंभीरता-आधारित अवधि, इंसिडेंट, काउंटर, cleanup, रेट लिमिटर, प्रतिष्ठा कैश और टेबल सेट कवर करता है — 39 जाँचें।

## नियम, प्रदाता या स्टोर जोड़ना

- **नियम:** `Detection\AbstractRule` से विस्तारित क्लास, जिसमें `getName()`, `getCategory()`, `$this->match(...)` का उपयोग करने वाला `check()` हो; इसे `RuleFactory::RULE_MAP` में रजिस्टर कीजिए; सकारात्मक **और** नकारात्मक टेस्ट; `README.md` (छह भाषा फ़ाइलें) और [डिटेक्शन नियम](03-Detection-Rules.hi.md) में नियम टेबल अपडेट कीजिए।
- **प्रदाता:** `ThreatIntel\ReputationProviderInterface` (`name()`, `lookup()`), `IpReputation` या `null`, उत्तर न दे सकने पर `ThreatIntelException`; इसे `ShieldFactory::buildProviders()` में जोड़िए; नकली ट्रांसपोर्ट के साथ टेस्ट कीजिए, नेटवर्क पर कभी नहीं।
- **स्टोर:** `Storage\BlockStoreInterface`; वैकल्पिक क्षमताएँ अलग interfaces हैं ताकि न्यूनतम स्टोर छोटा रहे। Expiry SQL में गणना कीजिए, `date()` से कभी नहीं।

## अटल कोड नियम

1. जिस forwarded हेडर को आपने स्वयं नहीं जोड़ा, उस पर कभी भरोसा न कीजिए (ADR-003)।
2. कोई स्वचालित परमानेंट बैन नहीं (ADR-002)।
3. इंफ्रास्ट्रक्चर विफलताएँ fail open होती हैं और लॉग होती हैं (ADR-006)।
4. घड़ी का स्वामी डेटाबेस है (ADR-009)।
5. कॉन्फ़िगरेशन टाइप्ड है; बेतुका मान `ConfigurationException` फेंकता है (F-10)।
6. `Shield` निर्णय देता है, `SecurityMiddleware` स्टोर करता है (ADR-005)।

## दस्तावेज़ पाइपलाइन

लंबा दस्तावेज़ीकरण `wiki/*.md` में रहता है और GitHub wiki पर प्रकाशित होता है। README छह भाषाओं में मौजूद है और नियम टेबल उन सभी में दिखती है।

```bash
ghagent wiki build --root .      # wiki/*.md → .ghagent/wiki with a sidebar and a footer
ghagent wiki verify --root .     # links, H1, fences, BOM/CRLF, orphan pages
ghagent wiki publish --root . --push --message "..."
ghagent doc --root .             # markdown lint over the repository
ghagent audit --root .           # repository hygiene score
```

`README.md` कैनोनिकल है; अनुवाद उसी का अनुसरण करते हैं। quick start या नियम टेबल में बदलाव सभी छह फ़ाइलों को छूता है।

## रिलीज़

1. `CHANGELOG.md`: `Unreleased` प्रविष्टियाँ आज की तारीख के साथ नए वर्ज़न के अंतर्गत ले जाइए।
2. जहाँ भी वर्ज़न दिखता है (badges, `CITATION.cff`) वहाँ उसे बढ़ाइए।
3. `composer test`, `composer phpstan`, `composer cs-check`, डेटाबेस self-test।
4. मालिक के रूप में commit कीजिए, `vX.Y.Z` टैग कीजिए, टैग push कीजिए।
5. `CHANGELOG.md` का वह सेक्शन बॉडी बनाकर GitHub release बनाइए।

## Pull requests

- प्रेरणा और संभावित false-positive विचार लिखिए।
- नकारात्मक टेस्ट के बिना नियम स्वीकार नहीं किया जाता।
- उसी commit में `CHANGELOG.md` अपडेट कीजिए; सार्वजनिक API या कॉन्फ़िगरेशन बदलने पर `README.md` और wiki अपडेट कीजिए।
- कभी secret, असली ग्राहक पता या प्रोडक्शन होस्ट नाम commit न कीजिए।
