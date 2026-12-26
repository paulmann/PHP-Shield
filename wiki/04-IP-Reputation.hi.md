# IP प्रतिष्ठा: AbuseIPDB.com और AbuseIPDB.ru
[English](04-IP-Reputation.md) · [Русский](04-IP-Reputation.ru.md) · [Deutsch](04-IP-Reputation.de.md) · [Español](04-IP-Reputation.es.md) · [中文](04-IP-Reputation.zh.md) · **हिन्दी**

दोनों सेवाएँ एक ही API v2 contract — `/check`, `Key:` हेडर, समान envelopes — बोलती हैं, इसलिए
लाइब्रेरी में एक ही client है, `ThreatIntel\AbuseIpDbProvider`, जो base URL से पैरामीटराइज़्ड है, और
`ReputationChecker` कॉन्फ़िगर किए गए प्रदाताओं को क्रम से आज़माता है।

## डिफ़ॉल्ट रूप से asynchronous

प्रतिष्ठा परत अनुरोध पथ में कभी नहीं बैठती। `Shield::inspect()` cache पढ़ता है और cache miss पर
`php_shield_reputation_queue` में एक पंक्ति लिखता है; उत्तर एक worker लाता है जो cron से चलता है। `'mode' => 'sync'`
पर केवल कम-ट्रैफ़िक endpoints, tests और CLI tools के लिए जाएँ।

| मोड | अनुरोध पथ | निर्णय कब लागू होता है |
|---|---|---|
| `async` (डिफ़ॉल्ट) | cache read + अधिकतम एक `INSERT` | worker द्वारा उत्तर संग्रहीत करने के बाद अगले अनुरोध से |
| `sync` | एक HTTP call, `timeout` द्वारा सीमित | तत्काल |

```bash
# every minute
* * * * * php /path/to/PHP-Shield/tools/reputation-worker.php >> /var/log/php-shield-reputation.log 2>&1

php tools/reputation-worker.php --status       # queue size, providers, mode
php tools/reputation-worker.php --ip=8.8.8.8   # one address now (debugging)
```

worker एक पंक्ति छापता है, जो लॉग के लिए उपयुक्त है:

```
processed=2 fetched=2 empty=0 failed=0 skipped=0 queued=0
```

जानने योग्य परिणाम:

- नए पते की पहली visit न कभी विलंबित होती है और न ही AbuseIPDB *के कारण* block होती है —
  स्कोर अगले अनुरोध पर confirm या clear होता है;
- `per_run` प्रति worker run calls को सीमित करता है, इसलिए दैनिक quota धीरे-धीरे खर्च होता है;
- असफल lookup `retry_after` backoff के साथ queue में बना रहता है, हटा नहीं दिया जाता;
- अगर worker नहीं चलता, तो कुछ नहीं टूटता: शील्ड लोकल नियमों के साथ काम करता रहता है और
  queue `max_queue` (डिफ़ॉल्ट 10 000) तक बढ़ती है — आगे के पते बिना सीमा बढ़ाए छोड़ दिए जाते हैं।

## कॉन्फ़िगरेशन

```php
$config['ip_reputation'] = [
    'enabled' => true,
    'mode' => 'async', // async (default) | sync
    'block_score' => 75,
    'flag_score' => 25,
    'cache_ttl' => 86400,
    'max_age_days' => 90,
    'timeout' => 2,        // sync mode only
    'queue_batch' => 50,   // addresses claimed per worker run
    'per_run' => 100,      // lookups per worker run (quota guard)
    'max_queue' => 10000,  // hard cap on the waiting queue; 0 = unlimited
    'retry_after' => 300,  // retry delay after a failed lookup
    'circuit_breaker' => ['failures' => 5, 'cooldown' => 120],
    'providers' => [
        ['name' => 'abuseipdb.com', 'base_url' => 'https://api.abuseipdb.com/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_API_KEY'],
        ['name' => 'abuseipdb.ru',  'base_url' => 'https://abuseipdb.ru/api/v2',
         'api_key' => null, 'api_key_env' => 'ABUSEIPDB_RU_API_KEY'],
    ],
];
```

`api_key` `null` ही रहता है; कुंजी `api_key_env` द्वारा नामित पर्यावरण चर से पढ़ी जाती है। कभी
कुंजी commit न करें, और न ही उसे डैशबोर्ड कॉन्फ़िगरेशन फ़ाइल में रखें।

## स्कोर निर्णय कैसे बनता है

| `abuseConfidenceScore` | परिणाम |
|---|---|
| `>= block_score` और whitelist में नहीं | इंसिडेंट + ब्लॉक (गंभीरता `high`, 90 से `critical`) + `403 ip_reputation` |
| `>= flag_score` | हर 10 मिनट में एक `ip_reputation_flag` इंसिडेंट, अनुरोध अनुमत |
| `flag_score` से नीचे | अनदेखा |
| `isWhitelisted = true` | हमेशा अनदेखा |

`monitor` मोड में ऊँचा स्कोर जर्नल होता है और अनुरोध फिर भी पार हो जाता है।

## परिचालन गारंटियाँ

- **कैश पहले।** Cache hit में नेटवर्क खर्च नहीं होता और यह `php_shield_ip_reputation` के ज़रिए साझा होता है।
- **`async` मोड में अनुरोध पथ API को कभी कॉल नहीं करता**: पता queue में डालकर आगे बढ़ जाता है।
- **विफलता पर backoff।** जिस lookup का उत्तर नहीं मिल सका वह `retry_after`
  सेकंड के साथ queue में रहता है, इसलिए outage worker को घुमा नहीं सकता और quota नहीं जला सकता।
- **प्राइवेट पते कभी query नहीं होते।** Loopback, RFC 1918, CGNAT और link-local रेंज
  छोड़ दिए जाते हैं: लोकल पते की कोई सार्वजनिक प्रतिष्ठा नहीं होती।
- **प्रदाता fallback।** विफल प्रदाता सवाल अगले को सौंपता है; उत्तर `findings` में
  `ip_reputation:<provider>` के रूप में रिकॉर्ड करता है कि कौन सा प्रदाता उत्तर लाया।
- **Quota अनुशासन।** `429` `Retry-After` या `X-RateLimit-Reset` से लिया गया विंडो खोलता है, और
  in-process कुछ भी retry नहीं होता: हर अगला lookup बचा quota जलाने के बजाय इंतज़ार करता है।
- **सर्किट ब्रेकर।** `circuit_breaker.failures` लगातार त्रुटियों के बाद प्रदाता
  `cooldown` सेकंड के लिए छोड़ दिया जाता है, फिर दोबारा आज़माया जाता है।
- **कतार सीमा।** `max_queue` प्रतीक्षारत कतार को सीमित करता है, ताकि घूमते स्रोत पते worker runs के बीच
  table को सीमा से बाहर न बढ़ा सकें।
- **Fail open।** Timeout, 5xx या अस्वीकृत कुंजी किसी आगंतुक को कभी block नहीं करती — शील्ड
  लोकल नियमों के साथ आगे बढ़ता है और गड़बड़ी जर्नल करता है।

## इंटीग्रेशन का परीक्षण

```bash
export ABUSEIPDB_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8

export ABUSEIPDB_RU_API_KEY=your-key
php tools/live-abuseipdb.php 8.8.8.8 --provider=ru
```

`tools/live-abuseipdb.php` कच्चा उत्तर, parse किया गया `IpReputation` और यह कि कॉन्फ़िगर की गई
thresholds block करेंगी या नहीं — छापता है। यह ठीक एक ही request करता है: quota मुफ़्त नहीं है।

## जब प्रतिष्ठा "ब्लॉक नहीं करती"

इस सूची को क्रम से देखिए — हर मद फ़ील्ड में देखी गई है:

1. `ip_reputation.enabled` `false` है;
2. `mode` `monitor` है (प्रतिष्ठा जर्नल होती है, कभी ब्लॉक नहीं);
3. कुंजी गायब, खाली या अस्वीकृत है — जर्नल में प्रदाता त्रुटि दिखती है;
4. स्कोर `block_score` से नीचे है — `flag_score` केवल जर्नल करता है;
5. पता प्रदाता द्वारा whitelisted है (`isWhitelisted = true`);
6. outage के बाद सर्किट ब्रेकर खुला है — `cooldown` का इंतज़ार कीजिए;
7. पता प्राइवेट या reserved है, इसलिए कभी query ही नहीं हुआ।

## लागत नियंत्रण

| कुंजी | प्रभाव |
|---|---|
| `cache_ttl` | 86 400 सेकंड का मतलब प्रति पता प्रति दिन एक query |
| `block_score` / `flag_score` | ऊँचा `flag_score` कम जर्नल एंट्री देता है, queries की संख्या वही रहती है |
| `max_age_days` | बड़ी विंडो ज़्यादा इतिहास लौटाती है, ज़्यादा request नहीं |
| `timeout` | 2 सेकंड काफ़ी है; लंबा timeout प्रदाता के बंद होने पर केवल अनुरोध पथ धीमा करता है |

AbuseIPDB quotas प्रति खाते होते हैं; प्रति-पता cache ही असली सुरक्षा है, और वह डिफ़ॉल्ट रूप से चालू है।
