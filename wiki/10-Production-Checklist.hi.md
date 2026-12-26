# प्रोडक्शन चेकलिस्ट
[English](10-Production-Checklist.md) · [Русский](10-Production-Checklist.ru.md) · [Deutsch](10-Production-Checklist.de.md) · [Español](10-Production-Checklist.es.md) · [中文](10-Production-Checklist.zh.md) · **हिन्दी**

एक डिप्लॉय चेकलिस्ट, उसी क्रम में जो आश्चर्य से बचाता है। हर मद कुछ ऐसा है जो इस पैटर्न के किसी असली डिप्लॉयमेंट में गलत हो चुका है।

## 1. लागू करने से पहले निरीक्षण करें

- [ ] `mode = monitor`
- [ ] पहले चलाने के लिए `auto_migrate = true` (या `../migrations/schema.sql` खुद लगाइए; `../config/production.php` इसे `false` करता है)
- [ ] डैशबोर्ड लाइव आँकड़े दिखाता है
- [ ] `php_shield_incidents` प्रकार, गंभीरता, एंडपॉइंट और फ़ील्ड से भर रहा है

## 2. अपने ट्रैफ़िक के मुताबिक ट्यून करें

- [ ] एक हफ़्ते के इंसिडेंट पढ़िए; केवल अपने कंटेंट एडिटरों पर आग उगलने वाले नियम बंद कीजिए
- [ ] `trusted_ips` को अपने नेटवर्क और मॉनिटरिंग पर सेट कीजिए, उससे चौड़ा कुछ नहीं
- [ ] `trusted_proxies` को ठीक उन्हीं प्रॉक्सी पर सेट कीजिए जो PHP के आगे हैं
- [ ] नकली `X-Forwarded-For` से क्लाइंट पता सत्यापित कीजिए ([रिवर्स प्रॉक्सी](09-Reverse-Proxies.hi.md) देखें)

## 3. स्टोरेज सख्त करें

- [ ] `auto_migrate = false` — अनुरोध पथ पर कोई DDL नहीं (`config/production.php` इसे सेट करता है)
- [ ] `migrations/schema.sql` लगा हुआ (जिसमें `php_shield_admin_login_attempts`, `php_shield_totp_counters` और `php_shield_rate_counters` शामिल हैं), स्कीमा drift जाँचा गया (`tools/db-selftest.php`)
- [ ] 2.2.0 से अपग्रेड कर रहे हैं: `migrations/schema.sql` में V-11 IPv4-mapped IPv6 नोट की समीक्षा की
- [ ] शील्ड के डेटाबेस उपयोगकर्ता पास `DROP`, `GRANT` या `FILE` विशेषाधिकार नहीं हैं
- [ ] `DatabaseRateLimiter::prune()` और `cleanup()` शेड्यूल किए गए हैं
- [ ] `ip_reputation.enabled` true होने पर `tools/reputation-worker.php` cron से हर मिनट चलता है
  (async मोड); `--status` कतार का आकार दिखाता है। गैर-खाली `DB_HOST`, `DB_USER`, `DB_PASS` और
  `DB_NAME` स्पष्ट रूप से सेट कीजिए — worker में localhost/root/खाली-पासवर्ड फ़ॉलबैक नहीं है
- [ ] प्रतिष्ठा कतार खाली होती है: `SELECT COUNT(*) FROM php_shield_reputation_queue` छोटी रहती है;
  worker रुकने पर `ip_reputation.max_queue` उसे सीमित करता है

## 4. समवर्तिता

- [ ] अगर एक से ज़्यादा PHP worker अनुरोध स्वीकार कर सकते हैं तो `rate_limiter = redis`
- [ ] Redis इंटरनेट से पहुँच योग्य नहीं है
- [ ] Redis outage का परीक्षण हुआ: अनुरोध फिर भी पार होने चाहिए (fail open) और लॉग होने चाहिए

## 5. प्रतिष्ठा

- [ ] पहले कुछ दिनों के लिए ऊँचे `block_score` (उदाहरण के लिए 90) के साथ `ip_reputation.enabled = true`
- [ ] कुंजियाँ पर्यावरण में रहती हैं (`ABUSEIPDB_API_KEY`, `ABUSEIPDB_RU_API_KEY`), कभी tree में नहीं
- [ ] `tools/live-abuseipdb.php` एक बार उत्तर देता है, और quota विंडो समझी गई है
- [ ] दूसरा प्रदाता fallback के रूप में कॉन्फ़िगर है

## 6. डैशबोर्ड

- [ ] `admin.password_hash` पर्यावरण से सेट; खाली हैश लॉगिन बंद करता है
- [ ] `DB_HOST`, `DB_USER`, `DB_PASS` और `DB_NAME` पर्यावरण में सेट — अन्यथा पैनल शुरू होने से इनकार करता है
- [ ] केवल HTTPS, `cookie_secure` `$_SERVER['HTTPS']` से resolve (या `config/production.php` द्वारा `true`)
- [ ] `admin.allowed_ips` भरा हुआ (खाली रहने तक पैनल चेतावनी देता है)
- [ ] पैनल भरोसेमंद नेटवर्क के बाहर से पहुँच योग्य हो तो `admin.totp_secret` कॉन्फ़िगर; यह वैध base32 होना चाहिए जो कम से कम 16 बाइट डिकोड करे (अमान्य सीक्रेट startup पर विफल होते हैं), और स्वीकृत कोड एक बार उपयोगी हैं
- [ ] कस्टम बाहरी कॉन्फ़िग `PHP_SHIELD_CONFIG_DIR` के ज़रिए स्पष्ट रूप से अनुमत है (`PHP_SHIELD_CONFIG` प्रोजेक्ट या उस डायरेक्टरी के अंदर ही रहना चाहिए)
- [ ] एडमिन लॉगिन लिमिटर/लॉकआउट का fail-closed व्यवहार सत्यापित कीजिए (state अनुपलब्ध होने पर 503) और आगंतुक पथ को fail-open रखिए
- [ ] वैकल्पिक रूप से `geoip` (लोकल CIDR,ISO CSV), `rule_feed` (Ed25519 कुंजी + `tools/rules-feed.php` cron + `cache_file`) और read-only मैलवेयर स्कैन (`tools/malware-scan.php`) कॉन्फ़िगर कीजिए
- [ ] `admin.reject_breached_passwords` बंद रखिए जब तक `api.pwnedpasswords.com` तक आउटबाउंड HTTPS अनुमत न हो; यह त्रुटियों पर fail open होता है
- [ ] पासकी के लिए `Support\WebAuthn` इस्तेमाल कर रहे हों, तो क्रेडेंशियल केवल ऑथेंटिकेटेड एडमिन क्रियाओं के बाद संग्रहीत कीजिए, origin/RP ID सत्यापित कीजिए और signature counter सहेजिए
- [ ] पाथ वेब-सर्वर स्तर पर प्रतिबंधित (allowlist, VPN या HTTP auth)
- [ ] डैशबोर्ड की कॉन्फ़िगरेशन फ़ाइल में कोई सीक्रेट नहीं (`/public/admin/config.php` git-ignored है)
- [ ] पहले लॉगिन के बाद एडमिन ऑडिट लॉग (`admin_*` इंसिडेंट) की समीक्षा कीजिए

## 7. हेडर और प्रतिक्रिया

- [ ] `SecurityHeaders::send()` अनुरोध में जल्दी कॉल होता है
- [ ] 403/429 प्रतिक्रिया बॉडी JSON या HTML है जैसी आपके क्लाइंट अपेक्षा करते हैं — `inspect()` आपको
      स्टेटस, कारण और detail string देता है

## 8. लागू करें, फिर निगरानी रखें

- [ ] `mode = block` पर स्विच कीजिए
- [ ] एक दिन 403/429 दर देखिए; अप्रत्याशित उछाल फ़ॉल्स पॉज़िटिव है, जीत नहीं
- [ ] मॉनिटर को अपनी अलर्टिंग में जोड़िए: इंसिडेंट दर, ब्लॉक गिनती, प्रतिष्ठा प्रदाता त्रुटियाँ
- [ ] रोलबैक दर्ज कीजिए: एक कॉन्फ़िगरेशन कुंजी वापस `monitor` पर

## रोलबैक

```php
$config['mode'] = 'monitor';   // stop blocking immediately, keep observing
```

और कुछ नहीं बदलता: पहले दिए गए ब्लॉक एक्सपायर होने तक रहते हैं, और ज़रूरत हो तो `unblockIp()` उन्हें साफ़ करता है।
पूर्ववत करने के लिए कोई माइग्रेशन नहीं है।
