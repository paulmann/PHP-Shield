-- PHP-Shield database schema
--
-- Tables are also created automatically on first use (config key
-- auto_migrate). For production, apply this file once and set
-- 'auto_migrate' => false so no DDL runs on the request path.
--
-- Keep this file in sync with src/Storage/MysqlBlockStore.php,
-- src/RateLimiting/DatabaseRateLimiter.php,
-- src/ThreatIntel/MysqlReputationCache.php and
-- src/ThreatIntel/MysqlReputationQueue.php.

CREATE TABLE IF NOT EXISTS php_shield_ip_blocks (
    ip_address VARCHAR(45) NOT NULL PRIMARY KEY,
    block_type ENUM('temporary', 'permanent') NOT NULL DEFAULT 'temporary',
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    reason VARCHAR(255) NULL,
    expires_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL,
    KEY idx_expires (expires_at),
    KEY idx_block_type (block_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS php_shield_incidents (
    id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
    ip_address VARCHAR(45) NOT NULL,
    user_id INT UNSIGNED NULL,
    incident_type VARCHAR(64) NOT NULL,
    description TEXT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    context JSON NULL,
    occurred_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_ip_time (ip_address, occurred_at),
    KEY idx_type_severity (incident_type, severity),
    KEY idx_occurred (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS php_shield_failed_attempts (
    ip_address VARCHAR(45) NOT NULL PRIMARY KEY,
    attempts INT UNSIGNED NOT NULL DEFAULT 0,
    last_attempt_at DATETIME NOT NULL,
    KEY idx_last_attempt (last_attempt_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Server-side brute-force lockout for the admin dashboard. Key format:
-- admin_login:<client IP>. Kept apart from the frontend failed-attempt counter.
CREATE TABLE IF NOT EXISTS php_shield_admin_login_attempts (
    attempt_key VARCHAR(191) NOT NULL PRIMARY KEY,
    failures INT UNSIGNED NOT NULL DEFAULT 0,
    last_failure_at DATETIME NOT NULL,
    locked_until DATETIME NULL,
    updated_at DATETIME NOT NULL,
    KEY idx_last_failure (last_failure_at),
    KEY idx_locked_until (locked_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Highest accepted TOTP time-step per admin secret (hash = SHA-256 of the
-- base32 secret). A code whose counter is <= last_used_counter is rejected.
CREATE TABLE IF NOT EXISTS php_shield_totp_counters (
    secret_hash CHAR(64) NOT NULL PRIMARY KEY,
    last_used_counter BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Sliding-window rate limit buckets: one row per key and window bucket.
-- The previous bucket is weighted by the time left in the current window.
-- The 2.1 table php_shield_rate_limit held one row per request and is no
-- longer written; it can be dropped after upgrading.
CREATE TABLE IF NOT EXISTS php_shield_rate_counters (
    rate_key VARCHAR(191) NOT NULL PRIMARY KEY,
    window_start BIGINT UNSIGNED NOT NULL,
    hits INT UNSIGNED NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL,
    KEY idx_window_start (window_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Shared cache for IP reputation readings (AbuseIPDB.com / AbuseIPDB.ru) and
-- the circuit-breaker state.
CREATE TABLE IF NOT EXISTS php_shield_ip_reputation (
    cache_key VARCHAR(190) NOT NULL PRIMARY KEY,
    payload JSON NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Queue of addresses waiting for an asynchronous reputation lookup.
CREATE TABLE IF NOT EXISTS php_shield_reputation_queue (
    ip_address VARCHAR(45) NOT NULL PRIMARY KEY,
    requested_at DATETIME NOT NULL,
    attempts INT UNSIGNED NOT NULL DEFAULT 0,
    last_error VARCHAR(255) NULL,
    next_attempt_at DATETIME NOT NULL,
    KEY idx_next_attempt (next_attempt_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Upgrade path from 1.x (blocks table without severity):
--   ALTER TABLE php_shield_ip_blocks
--       ADD COLUMN severity ENUM('low','medium','high','critical') NOT NULL DEFAULT 'medium'
--       AFTER block_type;

-- Upgrade note (V-11, 2.2.1): IpResolver now canonicalizes valid IPv6 and
-- stores IPv4-mapped IPv6 ("::ffff:1.2.3.4") as plain IPv4 "1.2.3.4".
-- Existing rows keep the old spelling and will not match the new key. Review
-- active blocks before upgrading:
--   SELECT ip_address, expires_at FROM php_shield_ip_blocks
--    WHERE LOWER(ip_address) LIKE '::ffff:%';
-- Re-add/merge such blocks under the dotted IPv4 key, then remove the old row.
-- Historical incident rows may stay as recorded under the old address.

-- Maintenance, to be scheduled (cron / event scheduler):
--   DELETE FROM php_shield_rate_counters WHERE window_start < UNIX_TIMESTAMP(NOW()) - 172800;
--   DELETE FROM php_shield_ip_blocks WHERE block_type = 'temporary' AND expires_at <= NOW();
--   DELETE FROM php_shield_incidents WHERE occurred_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
--   DELETE FROM php_shield_failed_attempts WHERE last_attempt_at < DATE_SUB(NOW(), INTERVAL 1 DAY);
--   DELETE FROM php_shield_admin_login_attempts WHERE last_failure_at < DATE_SUB(NOW(), INTERVAL 1 DAY) AND (locked_until IS NULL OR locked_until < NOW());
--   DELETE FROM php_shield_ip_reputation WHERE expires_at <= NOW();
--   DELETE FROM php_shield_reputation_queue WHERE requested_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
--   DELETE FROM php_shield_totp_counters WHERE updated_at < DATE_SUB(NOW(), INTERVAL 90 DAY);
