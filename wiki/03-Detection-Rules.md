# Detection rules
**English** · [Русский](03-Detection-Rules.ru.md) · [Deutsch](03-Detection-Rules.de.md) · [Español](03-Detection-Rules.es.md) · [中文](03-Detection-Rules.zh.md) · [हिन्दी](03-Detection-Rules.hi.md)

## The fourteen shipped rules

| Rule | Category | Scores | What it catches |
|---|---|---|---|
| `sql_injection` | injection | 50 `UNION SELECT`, 80 `DROP TABLE`, 60 `SLEEP(`, 70 `WAITFOR`, 30 tautology, 25 obfuscation | stacked queries, time-based probes, `' OR 1=1`, `/**/` and `/*!50000*/` comments, `CHAR()`/`CONCAT()`/`0x`, `INFORMATION_SCHEMA`, `INTO OUTFILE` |
| `xss` | xss | 90 `<script`, 80 dangerous attribute URI, 75 `data:text/html`, 60 event handler, 65 `eval(` | script injection, `on*=` handlers, `javascript:`/`data:` URIs, `srcdoc`, `document.cookie` |
| `command_injection` | injection | 85 `system(`/shell pipe to shell, 75 separators/`powershell -c`, 70 `$()`/paths, 60 backticked command | shell metacharacters, newlines, `$()`, `${IFS}`, pipes, Windows shells |
| `path_traversal` | path | 95 `/etc/shadow`, 90 `/etc/passwd`, 70 `../etc`/encoded, 60 repeated `../` | directory escape, sensitive file probes, `....//`, encoded traversals, `.htaccess` |
| `file_inclusion` | inclusion | 90 `expect://`, 85 `php://filter`/`phar://`, 80 remote include, 75 `php://input`/`zip://`, 70 other wrappers | wrapper abuse, RFI, `data://`, `glob://`, `file://` |
| `suspicious_header` | headers | 70 sqlmap/nikto/nmap/nuclei/ffuf, 60 masscan/zgrab/gobuster/wpscan | scanner User-Agents |
| `xxe` | injection | 75 `<!ENTITY`/`SYSTEM "file://…"`, 65 `<!DOCTYPE … [` | XML external entity payloads |
| `ssti` | injection | 75 `__class__`/`__mro__` chains, 65 template context objects, 60 `{% include %}` | server-side template injection |
| `nosql_injection` | injection | 55 JSON operator payloads, 45 `$ne`/`$where`/`$regex` | NoSQL/MongoDB operator injection |
| `deserialization` | injection | 80 PHP serialized objects, 75 Java streams/gadget classes | unsafe deserialization |
| `webshell` | webshell | 85 webshell names/`eval(base64_decode())`, 70 superglobal execution | webshell/backdoor payloads |
| `header_injection` | headers | 70 `%0d%0a` + header name, 55 CRLF pairs | HTTP header splitting |
| `ssrf` | ssrf | 75 cloud metadata, 65 private-network URLs/protocols | SSRF and metadata probes |
| `probe_path` | probe | 60 `/.env`/`/.git/`/dumps, 50 admin consoles, 25 WordPress probes | scanner path probing |

Values are tested as received and after up to three decoding passes (URL decoding, `stripslashes`,
HTML entities and NUL stripping), so `%253Cscript%253E` and `&lt;script&gt;` are caught too. Parameter
names, the raw `REQUEST_URI`, the raw body/JSON (up to `max_body_scan_bytes`) and the headers listed
in `scan_headers` are scanned as well, so a payload in `Referer`, `Cookie` or a JSON API body is still
seen. One finding per rule and field is recorded, so a twice-encoded payload cannot inflate its score.

## Scoring model

- a rule returns the first matching pattern per value, with its score and description;
- scores from different rules and different fields are summed;
- one finding per rule per field is recorded, so encoding a payload twice does not double the score;
- the sum is compared with `block_threshold` (50 by default) in `block` mode, and with
  `challenge_threshold` (30) in `challenge` mode;
- anything at or above `suspicious_threshold` (20) is journaled once per 10 minutes and never
  blocked on its own; repeated monitor/flag findings are throttled by `incident_throttle_seconds`.

Payload-rule scores add up, and high-confidence rules can cross `block_threshold` alone; a single
finding never causes a permanent block. Permanent blocks remain an operator decision. See
[Additional protections](16-Additional-Protections.md) for country blocking, the signed feed and scanners.

## Reading the journal to tune

```sql
SELECT incident_type, severity, COUNT(*) AS hits
FROM php_shield_incidents
WHERE occurred_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
GROUP BY incident_type, severity
ORDER BY hits DESC;
```

Then:

1. find the endpoint that produces the noise (`context` holds the endpoint and the field);
2. lower the rule score for that rule, or disable it: `rules.<name>.enabled = false`;
3. never raise `block_threshold` blindly — it hides real attacks along with the noise.

## False positives worth knowing

| Case | What happens | Fix |
|---|---|---|
| A security site accepts an abuse report containing `' UNION SELECT` | `sql_injection` scores high, the request is blocked in `block` mode | run that endpoint in `monitor` mode, or disable the rule for it |
| A CMS editor posts HTML with `onclick=` | `xss` fires on legitimate content | disable `xss` for the authenticated editor endpoint, keep it everywhere else |
| A file manager passes `../` in a legitimate path | `path_traversal` fires | normalise the path before the shield, or use a canonical `whitelisted_paths` entry |
| A monitoring robot uses a scanner-like User-Agent | `suspicious_header` fires | add the address to `trusted_ips` instead of weakening the rule |

Tuning per endpoint is done by calling `inspect()` with a different endpoint name and a configuration
that disables rules for it, or by scoring your own way and comparing with `block_threshold`.

## Writing a custom rule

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

Register it, then enable it:

```php
use Deynekin\PhpShield\Detection\RuleFactory;

RuleFactory::register('my_rule', MyRule::class);

$config['enabled_rules'][] = 'my_rule';
```

Requirements for a pull request that adds a rule:

1. a new class in `src/Detection/` extending `AbstractRule`;
2. `getName()`, `getCategory()`, `check()` implemented with `$this->match(...)`;
3. registration in `RuleFactory::RULE_MAP`, plus the name in `enabled_rules` **only if** the rule is
   safe by default;
4. **positive and negative** tests — a rule without a negative case is rejected;
5. the rule table updated in `README.md` (all six languages) and in this page.

Keep patterns conservative. A false positive in a security library is a customer outage; a false
negative is what the next layer exists for.
