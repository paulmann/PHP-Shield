<?php
declare(strict_types=1);

return [
    // Master switch for the whole shield.
    'enabled' => true,

    // monitor | challenge | block
    // Start with 'monitor' and switch to 'block' only after reviewing the
    // incidents table: signature detection needs tuning per application.
    'mode' => 'monitor',

    'enable_content_scanning' => true,
    'enable_header_scanning' => true,

    // Scan REQUEST_URI as well as GET/POST: parameters that never reach the
    // application (routing, rewrites) still hit the server.
    'scan_request_uri' => true,

    // Also scan the raw request body (JSON fields are unpacked recursively).
    // The caller may pass the body as the fifth inspect() argument; in web
    // SAPIs the shield reads php://input up to max_body_scan_bytes.
    'scan_raw_body' => true,
    'max_body_scan_bytes' => 65536,

    // Request headers scanned in addition to User-Agent. Values are checked
    // with every enabled rule; Cookie and authorization-like fields are
    // redacted in the incident journal.
    'scan_headers' => [
        'HTTP_REFERER',
        'HTTP_ORIGIN',
        'HTTP_COOKIE',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP'
    ],

    // Score thresholds
    'block_threshold' => 50,
    'challenge_threshold' => 30,
    'suspicious_threshold' => 20, // journaled once per 10 minutes, never blocked

    // Include matched rule names (e.g. xss, sql_injection) in the decision's
    // findings array returned to callers. Off by default: detailed names stay
    // in the incident journal, while callers get a generic reason.
    'expose_findings' => false,

    // Journal throttle for repeated monitor/flag findings from one address.
    'incident_throttle_seconds' => 600,

    // Block durations (seconds)
    'block_duration' => 3600,
    'rate_limit_block_duration' => 300,
    'max_failed_attempts' => 25,

    // Block lifetime per severity = block_duration × multiplier.
    // With the default block_duration above, the lifetimes are 30 min, 1 h,
    // 4 h and 12 h. A permanent block is never automatic — use the admin or
    // blockPermanently().
    'severity_block_multipliers' => [
        'low' => 0.5,
        'medium' => 1.0,
        'high' => 4.0,
        'critical' => 12.0
    ],

    // Create the tables on first use. Set to false in production and apply
    // migrations/schema.sql instead, so no DDL runs on the request path.
    // config/production.php is a ready preset with auto_migrate = false.
    'auto_migrate' => true,

    // Loopback only by default. Add your office/monitoring ranges explicitly:
    // every address listed here bypasses all checks. Invalid entries and
    // catch-all ranges (0.0.0.0, 0.0.0.0/0, ::/0) are rejected at construction.
    // Behind a local reverse proxy every visitor appears as 127.0.0.1: set
    // trusted_proxies and remove loopback from trusted_ips there.
    'trusted_ips' => [
        '127.0.0.1',
        '::1'
    ],

    // Only these addresses may set X-Forwarded-For / X-Real-IP
    'trusted_proxies' => [
        // '10.0.0.1',
        // '172.16.0.0/12'
    ],

    // Static blocked ranges in Wordfence-style shapes: exact IP, CIDR,
    // IPv4 wildcard/group (`192.0.2.*`, `192.0.2.[1-100]`) or linear range
    // (`192.0.2.1-192.0.2.100`). Checked before the block store.
    'blocked_ranges' => [],

    // URL path patterns skipped by content and header scanning (exact path or
    // `*` wildcard, e.g. `/health` or `/api/public/*`). Rate limits, blocks and
    // reputation still apply.
    'whitelisted_paths' => [],

    // Verify claimed search-engine crawlers by forward-confirmed reverse DNS
    // (FCrDNS). Disabled by default: enabling it adds DNS lookups to the
    // request path. Results are cached in the reputation cache.
    'crawler_verification' => [
        'enabled' => false,
        'cache_ttl' => 3600
    ],

    // Country blocking from a GeoIP CSV database (CIDR,ISO country code).
    // Empty allow list means "all countries except blocked_countries".
    'geoip' => [
        'enabled' => false,
        'database_path' => '',
        'blocked_countries' => [],
        'allowed_countries' => []
    ],

    // Signed external detection-rule feed. The request path reads the
    // cache file only; refresh it with tools/rules-feed.php.
    'rule_feed' => [
        'enabled' => false,
        'url' => '',
        'public_key' => '',
        'cache_file' => '',
        'max_rules' => 200,
        'timeout' => 2
    ],

    'rate_limits' => [
        'minute' => ['limit' => 60, 'window' => 60],
        'hour' => ['limit' => 1000, 'window' => 3600],
        'day' => ['limit' => 10000, 'window' => 86400]
    ],

    // Which detection rules to load
    'enabled_rules' => [
        'sql_injection',
        'xss',
        'command_injection',
        'path_traversal',
        'file_inclusion',
        'suspicious_header',
        'xxe',
        'ssti',
        'nosql_injection',
        'deserialization',
        'webshell',
        'header_injection',
        'ssrf',
        'probe_path'
    ],

    // Per-rule overrides
    'rules' => [
        'sql_injection' => ['enabled' => true],
        'xss' => ['enabled' => true],
        'command_injection' => ['enabled' => true],
        'path_traversal' => ['enabled' => true],
        'file_inclusion' => ['enabled' => true],
        'suspicious_header' => ['enabled' => true],
        'xxe' => ['enabled' => true],
        'ssti' => ['enabled' => true],
        'nosql_injection' => ['enabled' => true],
        'deserialization' => ['enabled' => true],
        'webshell' => ['enabled' => true],
        'header_injection' => ['enabled' => true],
        'ssrf' => ['enabled' => true],
        'probe_path' => ['enabled' => true]
    ],

    // IP reputation via AbuseIPDB.
    //
    // abuseipdb.ru implements the same API v2 contract as abuseipdb.com
    // (same paths, same `Key:` header, same envelopes), so both are listed as
    // providers and the checker tries them in order. Keys are read from the
    // environment when api_key is left empty — never commit a real key.
    //
    // mode:
    //   'async' (default) — the request path never calls the API: a known
    //     address is answered from the cache, an unknown one is queued and the
    //     worker (tools/reputation-worker.php, cron every minute) fills the
    //     cache. Nothing on the request path can be delayed by AbuseIPDB.
    //   'sync' — the lookup happens inline, bounded by `timeout`. Only for
    //     low-traffic endpoints or CLI tools.
    'ip_reputation' => [
        'enabled' => false,
        'mode' => 'async',
        'block_score' => 75, // abuseConfidenceScore that blocks
        'flag_score' => 25,  // score that is only journaled
        'cache_ttl' => 86400,
        'max_age_days' => 90,
        'timeout' => 2,
        'queue_batch' => 50, // addresses claimed per worker run
        'per_run' => 100,    // lookups per worker run (quota guard)
        'max_queue' => 10000, // hard cap on the waiting queue; 0 = unlimited
        'retry_after' => 300, // retry delay for a failed lookup
        'circuit_breaker' => [
            'failures' => 5,
            'cooldown' => 120
        ],
        'providers' => [
            [
                'name' => 'abuseipdb.com',
                'base_url' => 'https://api.abuseipdb.com/api/v2',
                'api_key' => null,
                'api_key_env' => 'ABUSEIPDB_API_KEY'
            ],
            [
                'name' => 'abuseipdb.ru',
                'base_url' => 'https://abuseipdb.ru/api/v2',
                'api_key' => null,
                'api_key_env' => 'ABUSEIPDB_RU_API_KEY'
            ]
        ]
    ],

    // Admin dashboard credentials
    'admin' => [
        'enabled' => true,
        'username' => 'admin',
        // Generate with: php -r "echo password_hash('your-secret', PASSWORD_DEFAULT);"
        // An empty hash disables login entirely.
        'password_hash' => '',
        'session_name' => 'php_shield_admin',
        'session_timeout' => 3600,
        'cookie_samesite' => 'Strict',
        // null = decide from $_SERVER['HTTPS']
        'cookie_secure' => null,
        // IP-based login throttle consumed through the rate limiter.
        'login_limit' => 5,
        'login_window' => 300,
        // Optional TOTP 2FA (base32 secret, RFC 6238, 30 s, 6 digits).
        // Leave empty to disable; the dashboard shows a warning while the IP
        // allowlist is empty.
        'totp_secret' => '',
        // Optional Have I Been Pwned k-anonymity check on admin login.
        // Disabled by default: enabling it adds one HTTPS lookup per login.
        'reject_breached_passwords' => false,
        // IP allowlist for the dashboard. DISABLED by default (an empty list
        // means no restriction). Fill it to restrict the panel to known
        // networks; an address outside the list gets 403 before the dashboard
        // touches the database. Forwarded headers are honoured only from
        // `trusted_proxies` above. Use config/production.php to enforce.
        'allowed_ips' => [
            // '203.0.113.0/24',
            // '198.51.100.7',
        ]
    ],

    // Rate limiter driver: 'database' or 'redis'
    'rate_limiter' => 'database',

    'redis' => [
        'host' => '127.0.0.1',
        'port' => 6379,
        'password' => null,
        'database' => 0,
        'prefix' => 'phpshield:rl:'
    ]
];
