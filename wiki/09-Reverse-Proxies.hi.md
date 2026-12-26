# रिवर्स प्रॉक्सी और क्लाइंट IP
[English](09-Reverse-Proxies.md) · [Русский](09-Reverse-Proxies.ru.md) · [Deutsch](09-Reverse-Proxies.de.md) · [Español](09-Reverse-Proxies.es.md) · [中文](09-Reverse-Proxies.zh.md) · **हिन्दी**

हर निर्णय — ब्लॉक, काउंटर, रेट लिमिट, प्रतिष्ठा — क्लाइंट पते से keyed होता है। वह पता गलत होना
सिर्फ़ खराब आँकड़े नहीं देता: वह बायपास देता है।

## नियम

`X-Forwarded-For` का सम्मान **केवल** तब होता है जब `REMOTE_ADDR` `trusted_proxies` में सूचीबद्ध हो, और चेन
**दाएँ से बाएँ** पढ़ी जाती है, भरोसेमंद हॉप छोड़ते हुए। कोई एंट्री तभी स्वीकार होती है जब उसके दाईं ओर का
हर हॉप भरोसेमंद प्रॉक्सी हो; खराब या खाली हॉप चलना रोक देता है और `REMOTE_ADDR` पर लौट आता है:

```text
X-Forwarded-For: 1.2.3.4, 203.0.113.9      (1.2.3.4 was supplied by the client, 203.0.113.9 appended by nginx)
REMOTE_ADDR:     10.0.0.5                  (trusted proxy)
→ client = 203.0.113.9
```

सबसे बाएँ वाली एंट्री पढ़ना — सहज पठन — क्लाइंट को उसकी अपनी पहचान का नियंत्रण सौंप देता है। अगर
वह नकली पता संयोग से किसी `trusted_ips` एंट्री से मेल खा जाए, तो पूरी शील्ड बायपास हो जाती है। यह
1.x में वास्तविक दोष था, 2.0.0 में ठीक हुआ और `IpResolverTest` से पिन किया गया है।

`X-Real-IP` केवल भरोसेमंद प्रॉक्सी से **और केवल तब इस्तेमाल होता है जब `X-Forwarded-For` मौजूद न हो**। पूरी
`X-Forwarded-For` चेन को प्राथमिकता दीजिए; एज प्रॉक्सी को `X-Real-IP` को ओवरराइट (append या pass through नहीं)
करने के लिए कॉन्फ़िगर कीजिए। `X-Forwarded-For` का मानक append मॉडल दाएँ-से-बाएँ चलने से संभाला जाता है।

## कॉन्फ़िगरेशन

```php
$config['trusted_proxies'] = [
    '10.0.0.5',          // nginx on the same host
    '172.16.0.0/12',     // the load balancer network
];
```

सूची सटीक रखिए। आपके प्रॉक्सी से ज़्यादा कवर करने वाला `/8` भी अलग आकार में वही बग है।
अमान्य रेंज और सर्व-ग्राही रेंज (`0.0.0.0/0`, `::/0`) चुपचाप हर peer को भरोसेमंद प्रॉक्सी मानने के बजाय
`ConfigurationException` से अस्वीकार किए जाते हैं।

## रेसिपी

**nginx उसी होस्ट पर:**

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```php
$config['trusted_proxies'] = ['127.0.0.1', '::1'];
```

**Cloudflare:** क्लाइंट पता `CF-Connecting-IP` में होता है, जिसे लाइब्रेरी नहीं पढ़ती (यह एक और हेडर है जिसे क्लाइंट सेट करने की कोशिश कर सकता है)। या तो origin पहुँच को Cloudflare रेंज तक सीमित कीजिए और
`X-Forwarded-For` को पता ढोने दीजिए, या `CF-Connecting-IP` खुद पढ़िए और अपना
`$server['REMOTE_ADDR']` `inspect()` में भेजिए। Cloudflare अपनी मौजूदा रेंज
<https://www.cloudflare.com/ips/> पर प्रकाशित करता है — पुरानी snapshot को हार्ड-कोड करने के बजाय वहीं से सूची कॉपी कीजिए।

**AWS ALB / NLB:** लोड-बैलेंसर subnet CIDR को `trusted_proxies` में डालिए; AWS की मौजूदा रेंज
<https://ip-ranges.amazonaws.com/ip-ranges.json> पर JSON के रूप में प्रकाशित हैं (`region` और
`service: "ELB"` / `"AMAZON"` से फ़िल्टर कीजिए)। AWS के रेंज बदलाव की घोषणा के बाद सूची जाँचिए।

**दो प्रॉक्सी एक पंक्ति में** (CDN → nginx → PHP): चेन `client, cdn-edge` है; दाएँ से बाएँ पढ़ना
और भरोसेमंद हॉप छोड़ना CDN एज पते पर उतरता है, जब तक एज भी `trusted_proxies` में न हो।
दोनों हॉप सूचीबद्ध कीजिए।

## IPv6

`IpResolver` IPv6 को `inet_ntop(inet_pton())` से सामान्यीकृत करता है, zone पहचानकर्ताओं
(`fe80::1%eth0`) और संपीड़ित रूपों सहित, ताकि `2001:db8::1` और `2001:0db8:0000::1` एक ही
पता हों। IPv4-mapped IPv6 (`::ffff:1.2.3.4`) सादे IPv4 `1.2.3.4` के रूप में संग्रहीत होता है, इसलिए दोनों रूप
एक ही block/incident कुंजी साझा करते हैं। `Ip\CidrMatcher` में CIDR मिलान दोनों फ़ैमिली के लिए
एक ही बाइनरी तुलना इस्तेमाल करता है।

## अपना सेटअप जाँचना

लॉग कीजिए कि शील्ड ने क्या तय किया, न कि आप क्या मानते हैं:

```php
error_log(json_encode([
    'remote' => $_SERVER['REMOTE_ADDR'] ?? null,
    'forwarded' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
    'client' => $decision['detail'],
]));
```

फिर नकली सबसे-बाएँ एंट्री के साथ अनुरोध भेजिए:

```bash
curl -H 'X-Forwarded-For: 127.0.0.1' https://example.test/
```

अगर उत्तर में क्लाइंट के रूप में `127.0.0.1` दिखे, तो रुकिए और `block` मोड सक्षम करने से पहले `trusted_proxies` ठीक कीजिए:
बाकी हर सुरक्षा इसी के नीचे है।

हर threat/rate-limit इंसिडेंट कॉन्टेक्स्ट में अब `client_ip` (resolved) और `remote_addr`
(कच्चा `REMOTE_ADDR`) भी होता है, ताकि बिना त्रुटि के भी जर्नल में असंगति दिखे। प्रॉक्सी टोपोलॉजी बदलते समय दोनों जाँचिए।
