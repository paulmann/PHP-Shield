# सुरक्षा
[English](14-Security.md) · [Русский](14-Security.ru.md) · [Deutsch](14-Security.de.md) · [Español](14-Security.es.md) · [中文](14-Security.zh.md) · **हिन्दी**

## लाइब्रेरी क्या वादा करती है

- भरोसेमंद पतों को कभी ब्लॉक नहीं किया जाता और न ही गिना जाता है।
- एक अकेला डिटेक्शन कभी परमानेंट बैन नहीं देता।
- इंफ्रास्ट्रक्चर विफलताएँ (डेटाबेस, Redis, प्रतिष्ठा API) अनुरोध पथ पर किसी विज़िटर को कभी ब्लॉक नहीं करतीं; वे लॉग होती हैं। एडमिन लॉगिन जानबूझकर fail-closed अपवाद है: अनुपलब्ध लॉगिन लिमिटर या पर्सिस्टेंट लॉकआउट स्टोर लॉगिन अस्वीकार करता है (HTTP 503) और लॉग करता है।
- सीक्रेट्स कभी लॉग में नहीं लिखे जाते और डैशबोर्ड द्वारा रेंडर नहीं होते; इंसिडेंट कॉन्टेक्स्ट रिडैक्ट होता है और एडमिन क्रियाएँ `admin_*` रिकॉर्ड के रूप में जर्नल होती हैं।
- एडमिन लॉगिन IP और सर्वर-साइड फेल्योर काउंटर से थ्रॉटल होता है (साथ ही डिफेंस इन डेप्थ के रूप में सेशन लॉकआउट), CSRF टोकन स्टेट बदलावों के बाद rotate होते हैं, और वैकल्पिक TOTP 2FA कॉन्फ़िगर होने पर लागू होता है; स्वीकृत TOTP टाइम-स्टेप सिंगल-यूज़ होते हैं।

ये वे अपरिवर्तनीय नियम (invariants) हैं जिनके विरुद्ध किसी बदलाव को परखा जाता है। `ShieldTest`, `SecurityMiddlewareTest` और `AdminDashboardTest` इन्हें एन्कोड करते हैं।

## कमज़ोरी की रिपोर्ट कैसे करें

सार्वजनिक issue न खोलिए। इस रिपॉज़िटरी के लिए GitHub निजी रिपोर्टिंग का उपयोग कीजिए (<https://github.com/paulmann/PHP-Shield/security/advisories/new>) और शामिल कीजिए:

- प्रभावित वर्ज़न, प्रतिलिपि (अनुरोध पेलोड या कॉन्फ़िगरेशन), देखा गया और अपेक्षित व्यवहार, और क्या यह समस्या दूरस्थ रूप से exploitable है;
- प्रारंभिक उत्तर तीन कार्यदिवसों के भीतर आता है।

कृपया विवरण प्रकाशित करने से पहले fix जारी करने के लिए उचित समय दीजिए। यदि आप गुप्त रहना नहीं चाहते तो `CHANGELOG.md` में श्रेय दिया जाता है। पूर्ण नीति:
[SECURITY.md](https://github.com/paulmann/PHP-Shield/blob/main/SECURITY.md)।

## 2.0.0 समीक्षा एक टेबल में

| ID | गंभीरता | फ़ाइंडिंग | स्थिति |
|---|---|---|---|
| F-01 | उच्च | `X-Forwarded-For` बाएँ से पढ़ा जाता था: क्लाइंट अपना पता खुद चुन सकता था और `trusted_ips` से मेल खाकर हर जाँच बायपास कर सकता था | ठीक किया गया |
| F-02 | उच्च | डैशबोर्ड: block/unblock/logout पर कोई CSRF टोकन नहीं, लॉगिन थ्रॉटल नहीं, session id regenerate नहीं होती, कुकीज़ में `SameSite`/`HttpOnly` नहीं | ठीक किया गया |
| F-03 | उच्च | डैशबोर्ड पूरा कॉन्फ़िगरेशन रेंडर करता था, जिसमें पासवर्ड hash और Redis पासवर्ड शामिल थे | ठीक किया गया |
| F-04 | मध्यम | हमलावर-नियंत्रित कॉन्टेक्स्ट पर `json_encode(..., JSON_THROW_ON_ERROR)`: एक अमान्य UTF-8 बाइट खतरा संभालने के भीतर exception उठा देता था | ठीक किया गया |
| F-05 | मध्यम | `mysqli_result` बिना जाँच उपयोग होता था — `false` पर `fetch_assoc()` घातक त्रुटि थी | ठीक किया गया |
| F-06 | मध्यम | `CREATE TABLE IF NOT EXISTS` हर अनुरोध पर चलता था (कंस्ट्रक्टर DDL) | ठीक किया गया (`auto_migrate`, प्रोडक्शन डिफ़ॉल्ट बंद) |
| F-07 | मध्यम | percent-encoded पेलोड matching से पहले decode नहीं होते थे; `REQUEST_URI` कभी स्कैन नहीं होता था | ठीक किया गया |
| F-08 | मध्यम | डिफ़ॉल्ट मोड `block` था; डिफ़ॉल्ट `trusted_ips` सभी प्राइवेट रेंज को छूट देता था | ठीक किया गया |
| F-09 | मध्यम | रेट-लिमिट उल्लंघन एक घंटे के लिए ब्लॉक करता था, NAT के पीछे स्वयं-कृत DoS | ठीक किया गया (300 सेकंड) |
| F-10 | मध्यम | अज्ञात `mode` चुपचाप ब्लॉकिंग बंद कर देता था; प्रकार अंधाधुंध cast होते थे | ठीक किया गया (`Support\Config` exception फेंकता है) |
| F-11 | निम्न | ब्लॉक expiry PHP की घड़ी से थी पर MySQL के `NOW()` से तुलना होती थी — ताज़ा ब्लॉक तुरंत expire हो जाते थे | ठीक किया गया (डेटाबेस घड़ी) |
| F-12 | निम्न | `SecurityHeaders` में हेडर नाम/मानों का सत्यापन नहीं (response splitting) | ठीक किया गया |
| F-13 | निम्न | `PayloadRedactor` में असीमित recursion | ठीक किया गया |
| F-14 | निम्न | backtick पैटर्न गद्य के किसी भी inline code से मेल खाता था | ठीक किया गया |
| F-15 | निम्न | `migrations/schema.sql` रनटाइम DDL से अलग हो गया था | ठीक किया गया |
| F-16 | निम्न | `src/Admin` PHPStan से बाहर था — सबसे अधिक लॉजिक वाली फ़ाइल सबसे कम जाँची जाती थी | ठीक किया गया |
| F-17 | सूचना | `Location` हेडर में `PHP_SELF`; `@new mysqli`, जो PHP ≥ 8.1 पर लौटने के बजाय exception फेंकता है | ठीक किया गया |

सभी सत्रह बंद हैं और हर ठीक किए गए दोष का एक regression टेस्ट है। सत्यापन टेबल और लाइव मापन सहित पूरी समीक्षा [docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md) में है।

## 2.2.0 समीक्षा एक टेबल में

| ID | गंभीरता | फ़ाइंडिंग | स्थिति |
|---|---|---|---|
| S-01 | उच्च | सिग्नेचर नियम SQL कमेंट, versioned comments, time-based फ़ंक्शन, `CHAR()`/`CONCAT()`, `on*` हैंडलर, `data:`/`srcdoc`, encoded traversal और stream wrappers से बायपास हो सकते थे | ठीक किया गया (विस्तारित नियम + adversarial टेस्ट) |
| S-02 | उच्च | एडमिन लॉगिन CSRF सत्यापन छोड़ देता था; block/unblock के बाद CSRF टोकन rotate नहीं होता था | ठीक किया गया |
| S-03 | उच्च | एडमिन DB क्रेडेंशियल `root`/खाली पासवर्ड पर fallback करते थे | ठीक किया गया (सभी `DB_*` चर आवश्यक) |
| S-04 | उच्च | एडमिन लॉगिन थ्रॉटल केवल सेशन-आधारित था; कोई एडमिन ऑडिट लॉग नहीं; 2FA विकल्प नहीं | ठीक किया गया (IP रेट लिमिट, `admin_*` जर्नल, वैकल्पिक TOTP) |
| S-05 | मध्यम | दोहरा/तिहरा URL-encoding और HTML entities डिटेक्शन बायपास करते थे; पैरामीटर नाम, raw body/JSON और अतिरिक्त हेडर स्कैन नहीं होते थे | ठीक किया गया |
| S-06 | मध्यम | `challenge_threshold` को `challenge` मोड में अनदेखा किया जाता था | ठीक किया गया |
| S-07 | मध्यम | `trusted_proxies` `0.0.0.0/0`/`::/0` और अमान्य CIDR स्वीकार करता था — गलत कॉन्फ़िगरेशन पर पूर्ण क्लाइंट-IP spoofing | ठीक किया गया (`ConfigurationException`) |
| S-08 | मध्यम | monitor/flag फ़ाइंडिंग्स इंसिडेंट जर्नल को flood कर सकती थीं | ठीक किया गया (`incident_throttle_seconds`, array caps) |
| S-09 | मध्यम | प्रतिष्ठा queue असीमित रूप से बढ़ सकती थी | ठीक किया गया (`ip_reputation.max_queue`) |
| S-10 | मध्यम | `DatabaseRateLimiter` प्रति अनुरोध एक पंक्ति डालता था; read-then-insert परमाणु नहीं था | ठीक किया गया (fixed-window परमाणु counter टेबल) |
| S-11 | मध्यम | डैशबोर्ड allowlist डिफ़ॉल्ट रूप से बंद था और चेतावनी नहीं थी | ठीक किया गया (पैनल चेतावनी, प्रोडक्शन प्रीसेट) |
| S-12 | मध्यम | एडमिन डैशबोर्ड `auto_migrate` की परवाह किए बिना DDL चलाता था; कोई प्रोडक्शन प्रीसेट नहीं | ठीक किया गया |
| S-13 | निम्न | अवधि `0`/`null` वाला अस्थायी ब्लॉक परमानेंट बन जाता था | ठीक किया गया |
| S-14 | निम्न | `PayloadRedactor` कई संवेदनशील key आकार चूक जाता था | ठीक किया गया |
| S-15 | निम्न | एडमिन `Location` हेडर unsanitized `REQUEST_URI` इस्तेमाल करता था; strict session मोड नहीं | ठीक किया गया |

सभी पंद्रह बंद हैं और regression टेस्ट से कवर हैं।

## 2.2.1 बाहरी ऑडिट एक टेबल में

| ID | गंभीरता | फ़ाइंडिंग | स्थिति |
|---|---|---|---|
| V-01 | उच्च | विकृत forwarded hops छोड़ दिए जाते थे; इंसिडेंट में raw peer पता नहीं था | ठीक किया गया: `REMOTE_ADDR` fallback के साथ सख्त दाएँ-से-बाएँ walk; इंसिडेंट कॉन्टेक्स्ट में `client_ip` और `remote_addr` |
| V-02 | उच्च | एडमिन brute-force लॉकआउट हमलावर के सेशन में था; लिमिटर fail open करता था | ठीक किया गया: पर्सिस्टेंट `php_shield_admin_login_attempts` लॉकआउट; एडमिन लॉगिन पर fail-closed सख्त लिमिटर (503 + लॉग); सेशन लॉकआउट बना रहा |
| V-03 | उच्च | tolerance विंडो में दोहराए गए TOTP कोड स्वीकार होते थे | ठीक किया गया: `php_shield_totp_counters` में प्रति-सीक्रेट सर्वोच्च-स्टेप का परमाणु claim (सेशन fallback); वही कोड अस्वीकृत, अगला स्टेप स्वीकृत |
| V-04 | मध्यम | `X-Real-IP` की प्राथमिकता तय नहीं थी / प्रॉक्सी overwrite नियम स्पष्ट नहीं | ठीक किया गया: केवल XFF अनुपस्थित होने पर उपयोग; टेस्ट और दस्तावेज़ non-proxy/present-XFF मामले तय करते हैं; `X-Real-IP` overwrite कीजिए |
| V-05 | मध्यम | `PHP_SHIELD_CONFIG` कोई भी PHP फ़ाइल लोड कर सकता था | ठीक किया गया: `ConfigPath` को `realpath()` प्रोजेक्ट रूट या `PHP_SHIELD_CONFIG_DIR` के भीतर चाहिए; अमान्य override अस्वीकृत/लॉग |
| V-06 | मध्यम | अमान्य TOTP सीक्रेट चुपचाप विफल होता था | ठीक किया गया: वैध base32 नहीं या ≥16 bytes में decode नहीं होने पर `ConfigurationException` |
| V-07 | मध्यम | decoding candidates बाइट बजट के बिना बढ़ सकते थे | ठीक किया गया: इनपुट का चार गुना कुल-बाइट बजट + 24-स्टेप कैप, कोई duplicate/NUL-only शाखा नहीं |
| V-08 | निम्न | कॉलर को दिखने वाले `findings` नियम नाम उजागर करते थे | ठीक किया गया: डिफ़ॉल्ट रूप से सामान्य `security_policy_violation`; `expose_findings = true` नाम बहाल करता है; जर्नल विवरण रखता है |
| V-09 | निम्न | `CASE WHEN … THEN` SQL regex में backtracking | ठीक किया गया: tempered possessive gap, कोई backtracking नहीं; long-tail और matching टेस्ट |
| V-10 | निम्न | बड़े अनुरोध बॉडी truncation से पहले पढ़े जाते थे | ठीक किया गया: scan सीमा से ऊपर घोषित `Content-Length` `php://input` छोड़ देता है |
| V-11 | निम्न | IPv4-mapped IPv6 का स्टोरेज key अलग था | ठीक किया गया: कैनोनिकल `inet_ntop(inet_pton())`; `::ffff:1.2.3.4` → `1.2.3.4`; `migrations/schema.sql` में माइग्रेशन नोट |
| V-12 | निम्न | fixed windows सीमा पर bursts की अनुमति देते थे; Redis increment/expire परमाणु नहीं थे | ठीक किया गया: भारित sliding windows, प्रति-विंडो MySQL buckets और परमाणु Redis Lua hash अपडेट |
| V-13 | निम्न | प्रतिष्ठा वर्कर root/खाली-पासवर्ड डिफ़ॉल्ट पर fallback करता था | ठीक किया गया: स्पष्ट गैर-खाली `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`; चर न होने पर exit 2 |
| V-14 | सूचना | `trusted_ips` unspecified और `/0` प्रविष्टियाँ स्वीकार करता था | ठीक किया गया: eager validation, अमान्य/unspecified/catch-all के लिए `ConfigurationException` |

सभी चौदह regression टेस्ट के साथ बंद हैं; पूरी टेबल और सत्यापन कमांड [docs/security-review.md](https://github.com/paulmann/PHP-Shield/blob/main/docs/security-review.md) में हैं।

## Wordfence / iya.ru समतुल्यता जोड़ (3.0.0)

- **डिटेक्शन:** आठ नए नियम (`xxe`, `ssti`, `nosql_injection`, `deserialization`,
  `webshell`, `header_injection`, `ssrf`, `probe_path`) Wordfence WAF श्रेणियों और
  iya.ru `ThreatDetection`/legacy `HackDetection` में पाए गए अंतरों को भरते हैं।
- **एक्सेस कंट्रोल:** `blocked_ranges` exact, CIDR, wildcard और linear IP रेंज का समर्थन करता है;
  `whitelisted_paths` स्पष्ट रूप से सूचीबद्ध URL के लिए स्कैनिंग छोड़ता है, बिना रेट लिमिट, ब्लॉक या प्रतिष्ठा बंद किए।
- **क्रॉलर सत्यापन:** `Ip\CrawlerVerifier` दावा किए गए सर्च-इंजन क्रॉलरों को FCrDNS से जाँचता है और परिणाम कैश करता है; नकली क्रॉलर User-Agent जर्नल या ब्लॉक होते हैं।
- **लॉगिन हार्डनिंग:** वैकल्पिक HIBP लीक-पासवर्ड जाँच, `Support\PasswordPolicy`,
  `Support\PasswordHasher` (Argon2id), साथ ही मौजूदा TOTP replay सुरक्षा और पर्सिस्टेंट लॉकआउट।
- **आउटबाउंड सुरक्षा:** `Ip\SsrfGuard` प्राइवेट/loopback/metadata गंतव्यों को अस्वीकार करता है और
  `CurlTransport` में लागू होता है।
- **मैलवेयर स्कैनिंग:** `Scanner\MalwareScanner` और `tools/malware-scan.php` एप्लिकेशन ट्री में webshell सिग्नेचर और ओब्फ़स्केटेड निष्पादन का पता लगाते हैं, फ़ाइलें बदले बिना।
- **GeoIP देश-ब्लॉकिंग:** `GeoIp\CsvCountryResolver` के साथ `geoip.blocked_countries` / `allowed_countries`; अज्ञात देश fail open होते हैं।
- **WebAuthn/passkeys:** `Support\WebAuthn` challenge, origin, RP ID और signature-counter जाँचों के साथ ES256/RS256 registration और assertions सत्यापित करता है (attestation statements जानबूझकर सत्यापित नहीं होते)।
- **हस्ताक्षरित बाहरी नियम फ़ीड:** `Detection\RuleFeed` अनुरोध पथ पर `rule_feed.cache_file` से Ed25519 envelopes सत्यापित करता है; `tools/rules-feed.php` नेटवर्क refresh करता है।
- **रनटाइम:** PHP 8.5.14+ आवश्यक है; PHPStan 2.2+ और CI PHP 8.5.14 पर चलते हैं।

### 3.0.0 ऑडिट फ़ाइंडिंग्स

| ID | गंभीरता | फ़ाइंडिंग | स्थिति |
|---|---|---|---|
| W-01 | उच्च | `whitelisted_paths` गैर-कैनोनिकल, एनकोडेड या dot-segment URI से मेल खा सकता था (और विकृत URI `/` पर fallback हो जाते थे), जिससे स्कैनिंग छूटती थी | ठीक किया गया: `PathMatcher::matchesRequestUri()` `%`, `..`, `//`, backslash, control characters और non-origin-form URI अस्वीकार करता है; regression टेस्ट जोड़े गए |
| W-02 | मध्यम | `CurlTransport` जाँच के समय DNS सत्यापित करता था और cURL को फिर से resolve करने देता था (DNS rebinding), साथ ही environment प्रॉक्सी मानता था | ठीक किया गया: `SsrfGuard::resolveSafeUrl()` जाँचे गए public पते लौटाता है; `CurlTransport` उन्हें `CURLOPT_RESOLVE` से pin करता है, प्रॉक्सी बंद करता है और HTTPS आवश्यक करता है |
| W-03 | मध्यम | हेडर नाम/मान CRLF सत्यापन के बिना जोड़े जाते थे | ठीक किया गया: `CurlTransport` भेजने से पहले अमान्य हेडर नाम और CR/LF/NUL मान अस्वीकार करता है |
| W-04 | निम्न | HIBP कैश exceptions एडमिन लॉगिन को fail open होने के बजाय तोड़ सकते थे | ठीक किया गया: `BreachedPasswordChecker` कैश `Throwable` पकड़ता है और फिर भी प्रदाता का उत्तर लौटाता है |
| W-05 | निम्न | PHP 8.5 ने `curl_close()` को deprecated किया और deprecation चेतावनी दी | ठीक किया गया: no-op कॉल हटा दिया गया |

सभी पाँच यूनिट टेस्ट के साथ बंद हैं; विवरण `docs/security-review.md` में हैं।

### 3.0.1 गहन-ऑडिट फ़ाइंडिंग्स

| ID | गंभीरता | फ़ाइंडिंग | स्थिति |
|---|---|---|---|
| D-01 | क्रिटिकल | एडमिन डैशबोर्ड में अनप्रमाणित `block`/`unblock` POST क्रियाएँ प्रमाणीकरण से पहले CSRF सत्यापन पास कर जाती थीं | ठीक किया गया: `index.php` और `AdminDashboard::blockIp()`/`unblockIp()` दोनों में प्रमाणीकरण आवश्यक है |
| D-02 | उच्च | `REQUEST_URI` बाहरी या dot-segment `Location` रीडायरेक्ट बना सकता था | ठीक किया गया: `safeRedirectPath()` scheme-relative, backslash, control, encoded separator/dot और `..` लक्ष्य अस्वीकार करता है |
| D-03 | उच्च | कमांड-इंजेक्शन subshell regex तैयार इनपुट पर द्विघातीय (quadratic) backtrack कर सकता था | ठीक किया गया: सीमित subshell/backtick/`${IFS}` quantifiers, regression timing टेस्ट जोड़ा गया |
| D-04 | उच्च | GeoIP/क्रॉलर जाँचें रेट लिमिट से पहले चलती थीं; block-मोड GeoIP अनुरोध इंसिडेंट जर्नल को flood कर सकते थे | ठीक किया गया: रेट लिमिट पहले चलती हैं; हर मोड में जर्नल लेखन थ्रॉटल होता है |
| D-05 | मध्यम | `challenge` मोड खराब प्रतिष्ठा और संदिग्ध User-Agent फ़ाइंडिंग्स के लिए ब्लॉक बनाता था | ठीक किया गया: दोनों बिना ब्लॉक किए `403 challenge_required` लौटाते हैं |
| D-06 | मध्यम | WebAuthn CBOR recursion, बड़े पेलोड, अनुपस्थित UP फ़्लैग और कमज़ोर RSA keys | ठीक किया गया: depth/size सीमाएँ, registration पर `UP+AT` आवश्यक, RSA >= 2048 bits |
| D-07 | मध्यम | NUL बाइट्स मैलवेयर स्कैन को पूरी तरह छोड़ देते थे | ठीक किया गया: स्कैन से पहले NUL बाइट्स हटा दिए जाते हैं |
| D-08 | मध्यम | nested कॉन्फ़िगरेशन accessors गलत-प्रकार वाले मौजूद मानों पर चुपचाप डिफ़ॉल्ट लौटाते थे | ठीक किया गया: गलत प्रकारों के लिए `ConfigurationException` फेंका जाता है |
| D-09 | मध्यम | प्रतिष्ठा cache/queue exceptions `lookup()` से निकलकर अनुरोध पथ में पहुँच जाते थे | ठीक किया गया: `lookup()` `Throwable` पकड़ता है, लॉग करता है और `null` लौटाता है |
| D-10 | निम्न | camelCase card keys और `...[truncated]` suffix `PayloadRedactor` को बायपास करते थे | ठीक किया गया: अतिरिक्त संवेदनशील tokens/substrings और लंबाई की पुनः जाँच |
| D-11 | मध्यम | हर अनुरोध पर GeoIP CSV parsing और rule-feed पुनः-सत्यापन | ठीक किया गया: path/mtime/size से keyed सीमित in-process caches; निर्माण पर sodium जाँचा जाता है |
| D-12 | निम्न | गैर-कैनोनिकल exact IPv6 रेंज कैनोनिकल पते से मेल नहीं खाती थी | ठीक किया गया: exact रेंज canonicalise होती हैं |
| D-13 | निम्न | `admin.allowed_ips` catch-all/unspecified पते स्वीकार करता था | ठीक किया गया: ऐसी प्रविष्टियाँ `ConfigurationException` फेंकती हैं |

सभी तेरह regression टेस्ट के साथ बंद हैं; सत्यापन PHP 8.5.14 पर चला (296 टेस्ट, 816 assertions, PHPStan level max 0 errors, coding standard clean)। WebAuthn attestation statements नीचे residual risk 15 में दस्तावेज़ीकृत रूप से जानबूझकर अमान्य रहते हैं।

## अवशिष्ट जोखिम — तैनाती से पहले इन्हें पढ़िए

1. **सिग्नेचर डिटेक्शन WAF नहीं है।** ओब्फ़स्केटेड पर सिंटैक्स रूप से वैध पेलोड अभी भी पास होते हैं;
   2.2 ने पैटर्न और decode गहराई बढ़ाई, लाइब्रेरी को parser नहीं बनाया। Prepared
   statements और output encoding पहले आते हैं; यह लाइब्रेरी वह परत है जो शोर पर ध्यान देती है।
2. **प्रतिष्ठा सलाहकारी है।** `block_score` से नीचे कुछ भी ब्लॉक नहीं होता, डिज़ाइन से — किसी तृतीय-पक्ष डेटाबेस की खराब प्रविष्टि किसी विज़िटर को बाहर नहीं कर सकती।
3. **Fail-open एक समझौता है** (ADR-006)। डेटाबेस आउटेज के दौरान कोई नया ब्लॉक दर्ज नहीं होता, इसलिए आउटेज के दौरान शुरू हुआ हमला याद नहीं रहता।
4. **AbuseIPDB.ru कॉन्ट्रैक्ट से सत्यापित है, लाइव नहीं।** होस्ट ने 2026-11-07 को उत्तर नहीं दिया;
   parser, URL, `Key:` हेडर और 401/422/429 हैंडलिंग fixtures से कवर हैं। सेवा पहुँच में आने पर `tools/live-abuseipdb.php <ip> --provider=ru` फिर चलाइए।
5. **Redis विफलता विज़िटर ट्रैफ़िक के लिए "allowed" लौटाती है।** दस्तावेज़ीकृत; एडमिन लॉगिन पथ
   strict capability का उपयोग करता है और इसके बजाय fail closed होता है।
6. **दोनों रेट लिमिटर भारित दो-बकेट अनुमान का उपयोग करते हैं** और उसके बाद read करते हैं, न कि प्रति-अनुरोध सटीक timestamp लॉग। यह सीमा पर पूर्ण दोहरीकरण हटाता है; परमाणु multi-worker परिशुद्धता के लिए Redis इस्तेमाल कीजिए।
7. **`scan_raw_body` केवल वेब SAPIs में `php://input` पढ़ता है** (या जब कॉलर बॉडी को पाँचवाँ `inspect()` आर्ग्युमेंट पास करता है); `max_body_scan_bytes` लंबी बॉडी truncate करता है।
8. **TOTP 2FA और IP allowlist वैकल्पिक हैं।** डैशबोर्ड चेतावनी देता है जब तक `admin.allowed_ips` खाली है और TOTP केवल तब लागू करता है जब `admin.totp_secret` कॉन्फ़िगर हो; प्रोडक्शन में दोनों सेट कीजिए।
9. **एडमिन प्रमाणीकरण fail-closed है।** यदि रेट लिमिटर, एडमिन लॉकआउट स्टोर या TOTP replay
   स्टोर पहुँच से बाहर है, तो लॉगिन अस्वीकार और लॉग होता है। स्कीमा migrated रखिए और 503
   पथ की मॉनिटरिंग कीजिए; विज़िटर ट्रैफ़िक ADR-006 fail-open कॉन्ट्रैक्ट बनाए रखता है।
10. **क्रॉलर सत्यापन DNS lookups करता है** जब `crawler_verification.enabled` true है; FCrDNS जाँच की ज़रूरत न हो तो इसे बंद रखिए, और `crawler_verification.cache_ttl` तदनुसार सेट कीजिए।
11. **`whitelisted_paths` उन पथों के लिए पेलोड/हेडर स्कैनिंग बंद करता है।** सूची न्यूनतम रखिए
   और ऐसे पथ कभी whitelist न कीजिए जो एप्लिकेशन-स्तरीय सत्यापन के बिना उपयोगकर्ता इनपुट लेते हैं।
12. **मैलवेयर स्कैनर सिग्नेचर-आधारित है** (Wordfence के लोकल सिग्नेचर की तरह यह एक परत है, गारंटी नहीं); फ़ाइलें हटाने या फिर से लिखने से पहले फ़ाइंडिंग्स की मैन्युअल समीक्षा कीजिए।
13. **GeoIP देश-ब्लॉकिंग लोकल CSV डेटाबेस पर भरोसा करती है।** फ़ाइल को अद्यतन, प्रतिबंधित और
    read-only रखिए; गुम या पुरानी फ़ाइल गलत देशों को अनुमति या मनाही दे सकती है। अज्ञात देश fail open होते हैं।
14. **बाहरी नियम फ़ीड हस्ताक्षरित होना चाहिए।** Ed25519 निजी key को प्रोडक्शन key material मानिए;
    कॉन्फ़िगरेशन में केवल public key होनी चाहिए, और cache फ़ाइल वेब उपयोगकर्ता के लिए writable नहीं होनी चाहिए।
15. **WebAuthn attestation सत्यापित नहीं होती।** रजिस्ट्रेशन को प्रमाणित एडमिन क्रिया आवश्यक करनी चाहिए,
    क्रेडेंशियल और signature counters सर्वर-साइड संग्रहीत होने चाहिए, और origin/RP ID साइट से मेल खाने चाहिए।
16. **SSRF-pinned ट्रांसपोर्ट केवल direct है।** `CurlTransport` environment प्रॉक्सी बंद करता है; आउटबाउंड प्रॉक्सी आवश्यक तैनातियों को समतुल्य जाँचों वाला कस्टम `HttpTransportInterface` देना चाहिए।

## तैनाती की हार्डनिंग

[प्रोडक्शन चेकलिस्ट](10-Production-Checklist.hi.md) इस पृष्ठ का ऑपरेशनल रूप है। तीन सबसे महत्वपूर्ण बिंदु:

- `trusted_ips` और `trusted_proxies` न्यूनतम रखिए, और नकली हेडर से सत्यापित कीजिए;
- keys environment में रखिए, कभी ट्री में नहीं — और कभी डैशबोर्ड कॉन्फ़िगरेशन फ़ाइल में नहीं;
- डैशबोर्ड को केवल पासवर्ड के पीछे नहीं, वेब सर्वर के अपने एक्सेस कंट्रोल के पीछे रखिए।
