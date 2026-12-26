# स्टेट और स्टोरेज
[English](06-State-and-Storage.md) · [Русский](06-State-and-Storage.ru.md) · [Deutsch](06-State-and-Storage.de.md) · [Español](06-State-and-Storage.es.md) · [中文](06-State-and-Storage.zh.md) · **हिन्दी**

`Middleware\SecurityMiddleware` केवल स्टेट का मालिक है और कुछ नहीं: ब्लॉक, इंसिडेंट जर्नल,
विफल-प्रयास काउंटर, क्लीनअप और आँकड़े। यह कभी पेलोड स्कैन नहीं करता — वह निर्णय परत का काम है (ADR-005)।

इस तक शील्ड के ज़रिए पहुँचिए:

```php
$state = $shield->middleware();
```

## ब्लॉक

```php
$state->isIpBlocked('203.0.113.5');

$state->blockIp('203.0.113.5', 'scanner', $state::SEVERITY_HIGH);   // temporary, lifetime from severity
$state->blockPermanently('203.0.113.5', 'manual decision');          // operator only
$state->unblockIp('203.0.113.5');

$state->activeBlocks(50);      // the 50 newest active blocks, for a dashboard or a CLI report
```

गैर-धनात्मक अवधि वाला अस्थायी ब्लॉक कभी परमानेंट नहीं बनता: `blockIp()` उसे तब अनदेखा करता है जब
`block_duration` `0` हो, `AdminDashboard::blockIp()` 3600 सेकंड का डिफ़ॉल्ट लागू करता है, और
`MysqlBlockStore::block()` उपयोग योग्य अवधि के बिना अस्थायी ब्लॉक पर वही 3600 सेकंड का डिफ़ॉल्ट लागू करता है। केवल
स्पष्ट `permanent` ब्लॉक को ही कोई एक्सपायरी नहीं मिलती।

## विफल प्रयास

```php
$state->recordFailedAttempt('203.0.113.5');   // call it from your login handler
$state->failedAttempts('203.0.113.5');
$state->clearFailedAttempts('203.0.113.5');   // after a successful login
```

`max_failed_attempts` (25) पर अगली रिक्वेस्ट एक बार ब्लॉक होती है और काउंटर साफ़ कर दिया जाता है।

## इंसिडेंट

```php
$state->recordIncident('203.0.113.5', 'login_bruteforce', 'Ten failed logins', 'high', ['endpoint' => '/login'], $userId);
$state->recentIncidentCount('203.0.113.5', 600);   // last 10 minutes
$state->recentIncidents(50);
```

`context` आर्ग्युमेंट स्टोरेज से पहले `Support\PayloadRedactor` से रीडैक्ट किया जाता है (संवेदनशील कुंजियाँ,
ऑब्जेक्ट, गहराई, स्ट्रिंग लंबाई और array आइटम सीमाएँ), और अमान्य UTF-8 के प्रतिस्थापन के साथ JSON-एनकोड होता है,
ताकि बाइनरी पेलोड खतरा-प्रबंधन को घातक `JsonException` में न बदल दे (यह 1.x का दोष था) और
क्रेडेंशियल जर्नल में न लीक हों।

## आँकड़े और रखरखाव

```php
$stats = $state->stats();   // totals by type and severity, top addresses, active block count
$state->cleanup(30);        // retention in days: expired blocks, old incidents, stale counters/admin failures
```

दोनों तरह की सफ़ाई शेड्यूल कीजिए: शील्ड टेबल के लिए `cleanup()` और
रेट-लिमिट टेबल के लिए `DatabaseRateLimiter::prune()`।

```sql
DELETE FROM php_shield_ip_blocks        WHERE block_type = 'temporary' AND expires_at <= NOW();
DELETE FROM php_shield_incidents        WHERE occurred_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
DELETE FROM php_shield_failed_attempts  WHERE last_attempt_at < DATE_SUB(NOW(), INTERVAL 1 DAY);
DELETE FROM php_shield_admin_login_attempts WHERE last_failure_at < DATE_SUB(NOW(), INTERVAL 1 DAY) AND (locked_until IS NULL OR locked_until < NOW());
DELETE FROM php_shield_rate_counters    WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
DELETE FROM php_shield_ip_reputation    WHERE expires_at <= NOW();
```

## टेबल

| टेबल | सामग्री |
|---|---|
| `php_shield_ip_blocks` | अस्थायी और परमानेंट ब्लॉक, `severity`, `reason` और `expires_at` के साथ |
| `php_shield_incidents` | जर्नल: प्रकार, गंभीरता, विवरण, JSON कॉन्टेक्स्ट, पता, user id |
| `php_shield_failed_attempts` | अंतिम प्रयास समय के साथ प्रति पता काउंटर |
| `php_shield_admin_login_attempts` | सर्वर-साइड एडमिन लॉगिन विफलता काउंटर, अंतिम विफलता और `locked_until`, कुंजी `admin_login:<client IP>` |
| `php_shield_totp_counters` | एडमिन सीक्रेट के SHA-256 प्रति उच्चतम स्वीकृत TOTP टाइम-स्टेप; कोड एक बार उपयोगी बनाता है |
| `php_shield_reputation_queue` | AbuseIPDB lookup की प्रतीक्षा करते पते (async मोड), attempts और `next_attempt_at` के साथ |
| `php_shield_rate_counters` | स्लाइडिंग-विंडो बकेट: प्रति रेट-लिमिट कुंजी और विंडो शुरुआत एक पंक्ति, hit count के साथ; पिछला बकेट पढ़ते समय भारित होता है |
| `php_shield_ip_reputation` | कैश किए प्रतिष्ठा उत्तर अपनी एक्सपायरी के साथ |

स्कीमा `../migrations/schema.sql` है। `auto_migrate` `true` रहने तक टेबल पहले उपयोग पर बनती हैं; प्रोडक्शन में
स्कीमा एक बार लगाइए और `auto_migrate` को `false` कर दीजिए (या `../config/production.php` इस्तेमाल
कीजिए), ताकि अनुरोध पथ पर कोई DDL न चले। 2.1 की टेबल
`php_shield_rate_limit` अब नहीं लिखी जाती और अपग्रेड के बाद drop की जा सकती है।

## स्टोरेज इंटरफ़ेस

| इंटरफ़ेस | उद्देश्य |
|---|---|
| `Storage\BlockStoreInterface` | ब्लॉक, इंसिडेंट, आँकड़े — स्टेट स्टोर को जो न्यूनतम करना चाहिए |
| `Storage\FailedAttemptStoreInterface` | वैकल्पिक: काउंटर और वृद्धि |
| `Storage\MaintenanceStoreInterface` | वैकल्पिक: retention क्लीनअप और pruning |
| `Storage\AdminLoginStoreInterface` | वैकल्पिक: स्थायी एडमिन विफलता काउंटर, लॉकआउट और क्लीनअप |
| `Storage\TotpReplayStoreInterface` | वैकल्पिक: प्रति सीक्रेट atomic उच्चतम-प्रयुक्त TOTP काउंटर |

न्यूनतम कस्टम स्टोर केवल पहला इंटरफ़ेस लागू करता है और शील्ड शालीनता से क्षीण होता है: काउंटर और
क्लीनअप बस उपलब्ध नहीं रहते। वैकल्पिक स्थायी इंटरफ़ेस न होने पर एडमिन पथ सेशन लॉकआउट/TOTP काउंटर पर
लौटता है; `MysqlBlockStore` सभी को लागू करता है।

```php
$shield = ShieldFactory::createWithComponents($blockStore, $rateLimiter, $config);
```

कस्टम स्टोर को घड़ी का अनुबंध निभाना चाहिए: एक्सपायरी की तुलना और गणना SQL में कीजिए
(`NOW()`, `DATE_ADD`, `DATE_SUB`), PHP में `date()` से कभी नहीं।
