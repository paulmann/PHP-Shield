<?php
/**
 * PHP-Shield Admin Interface
 *
 * Every POST, including login, is protected by a per-session anti-CSRF token
 * that rotates after each successful state change. Protect this endpoint
 * further at the web-server level (IP allowlist, VPN, HTTP authentication):
 * the login form is only as strong as its password.
 */

declare(strict_types=1);

use Deynekin\PhpShield\Admin\AdminAccess;
use Deynekin\PhpShield\Admin\AdminDashboard;
use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\RateLimiting\DatabaseRateLimiter;
use Deynekin\PhpShield\Storage\MysqlBlockStore;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\ConfigPath;
use Deynekin\PhpShield\Support\SecurityHeaders;
use Deynekin\PhpShield\ThreatIntel\BreachedPasswordChecker;
use Deynekin\PhpShield\ThreatIntel\CurlTransport;
use Deynekin\PhpShield\ThreatIntel\MysqlReputationCache;

require_once __DIR__ . '/../../vendor/autoload.php';

SecurityHeaders::send([
    'Content-Security-Policy' => "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    'Cache-Control' => 'no-store, no-cache, must-revalidate, max-age=0',
]);

$projectRoot = dirname(__DIR__, 2);

try {
    $configFile = ConfigPath::resolve(
        $projectRoot,
        $projectRoot . '/config/default.php',
        getenv('PHP_SHIELD_CONFIG'),
        getenv('PHP_SHIELD_CONFIG_DIR')
    );
} catch (ConfigurationException $exception) {
    error_log('PHP-Shield admin: rejected configuration path: ' . $exception->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Configuration path rejected.');
}

try {
    $config = Config::fromFile($configFile);
} catch (Throwable $exception) {
    error_log('PHP-Shield admin: configuration failed to load: ' . $exception->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Invalid configuration.');
}

$autoMigrate = filter_var($config['auto_migrate'] ?? false, FILTER_VALIDATE_BOOLEAN);

// IP allowlist (admin.allowed_ips). Empty list = disabled. Checked before the
// database is touched, so a stranger cannot even open a connection.
try {
    $access = new AdminAccess($config);
} catch (ConfigurationException $exception) {
    error_log('PHP-Shield admin: invalid configuration: ' . $exception->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Invalid configuration.');
}

/** @var array<string, mixed> $serverData */
$serverData = $_SERVER;

if (!$access->allowsRequest($serverData)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Forbidden.');
}

if (!class_exists(mysqli::class)) {
    http_response_code(500);
    exit('The mysqli extension is required for the admin dashboard.');
}

$dbHost = getenv('DB_HOST');
$dbUser = getenv('DB_USER');
$dbPass = getenv('DB_PASS');
$dbName = getenv('DB_NAME');

if (!is_string($dbHost) || $dbHost === ''
    || !is_string($dbUser) || $dbUser === ''
    || !is_string($dbPass) || $dbPass === ''
    || !is_string($dbName) || $dbName === ''
) {
    http_response_code(500);
    exit('The admin dashboard requires DB_HOST, DB_USER, DB_PASS and DB_NAME environment variables.');
}

try {
    $mysqli = new mysqli($dbHost, $dbUser, $dbPass, $dbName);
} catch (mysqli_sql_exception $exception) {
    error_log('PHP-Shield admin: database connection failed: ' . $exception->getMessage());
    http_response_code(500);
    exit('Database connection failed.');
}

$store = new MysqlBlockStore($mysqli, $autoMigrate);
$limiter = new DatabaseRateLimiter($mysqli, $autoMigrate);
$clientIp = $access->clientIp($serverData);
$breachedPasswordChecker = null;
/** @var mixed $adminConfig */
$adminConfig = $config['admin'] ?? null;
$rejectBreachedPasswords = is_array($adminConfig)
    && filter_var($adminConfig['reject_breached_passwords'] ?? false, FILTER_VALIDATE_BOOLEAN);

if ($rejectBreachedPasswords) {
    $breachedPasswordChecker = new BreachedPasswordChecker(
        new CurlTransport(),
        new MysqlReputationCache($mysqli, $autoMigrate)
    );
}

try {
    $dashboard = new AdminDashboard($store, $config, null, $limiter, $clientIp, $breachedPasswordChecker);
} catch (ConfigurationException $exception) {
    error_log('PHP-Shield admin: invalid configuration: ' . $exception->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Invalid configuration.');
}

$requestUri = isset($serverData['REQUEST_URI']) && is_string($serverData['REQUEST_URI']) ? $serverData['REQUEST_URI'] : '';
$self = AdminDashboard::safeRedirectPath($requestUri);

$method = isset($serverData['REQUEST_METHOD']) && is_string($serverData['REQUEST_METHOD'])
    ? $serverData['REQUEST_METHOD']
    : 'GET';
$action = isset($_POST['action']) && is_string($_POST['action']) ? $_POST['action'] : '';
$token = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : null;

$error = '';
$notice = '';

$messages = [
    'blocked' => 'The address has been blocked.',
    'unblocked' => 'The address has been unblocked.',
    'invalid-ip' => 'That is not a valid IP address.',
];

$messageCode = isset($_GET['msg']) && is_string($_GET['msg']) ? $_GET['msg'] : '';
$notice = $messages[$messageCode] ?? '';

if ($method === 'POST' && $action !== '') {
    if (!$dashboard->validateCsrfToken($token)) {
        http_response_code(400);
        $error = 'Invalid or expired form token. Reload the page and try again.';
    } elseif ($action === 'login') {
        $username = isset($_POST['username']) && is_string($_POST['username']) ? $_POST['username'] : '';
        $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';
        $totpCode = isset($_POST['totp_code']) && is_string($_POST['totp_code']) ? $_POST['totp_code'] : null;
        $lockout = $dashboard->getLockoutRemaining();

        if ($lockout > 0) {
            http_response_code(429);
            $error = "Too many failed attempts. Try again in {$lockout} seconds.";
        } elseif ($dashboard->authenticate($username, $password, $totpCode)) {
            header('Location: ' . $self, true, 303);
            exit;
        } else {
            $lastError = $dashboard->getLastAuthError();

            if ($lastError === 'rate_limited' || $lastError === 'locked') {
                http_response_code(429);
                $error = 'Too many login attempts. Try again later.';
            } elseif ($lastError === 'rate_limiter_unavailable' || $lastError === 'auth_state_unavailable') {
                http_response_code(503);
                $error = 'Login is temporarily unavailable.';
            } elseif ($lastError === 'breached_password') {
                http_response_code(403);
                $error = 'This password appeared in a data breach. Choose a new password.';
            } elseif ($lastError === 'disabled') {
                http_response_code(403);
                $error = 'Login is disabled by configuration.';
            } else {
                http_response_code(401);
                $error = 'Invalid credentials.';
            }
        }
    } elseif (!$dashboard->isAuthenticated()) {
        http_response_code(403);
        $error = 'Authentication required.';
    } elseif ($action === 'logout') {
        $dashboard->logout();
        header('Location: ' . $self, true, 303);
        exit;
} elseif ($action === 'block' || $action === 'unblock') {
    $ip = isset($_POST['ip']) && is_string($_POST['ip']) ? trim($_POST['ip']) : '';
    $packedIp = @inet_pton($ip);

    if ($packedIp !== false) {
        if (strlen($packedIp) === 16 && substr($packedIp, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $packedIp = substr($packedIp, 12);
        }

        $canonicalIp = @inet_ntop($packedIp);

        if ($canonicalIp !== false) {
            $ip = $canonicalIp;
        }
    }

    if ($action === 'unblock') {
            $done = $dashboard->unblockIp($ip);
        } else {
            $reason = isset($_POST['reason']) && is_string($_POST['reason']) ? $_POST['reason'] : 'Manual block';
            $durationRaw = $_POST['duration'] ?? null;
            $duration = is_string($durationRaw) && is_numeric($durationRaw) ? (int) $durationRaw : 3600;
            $type = isset($_POST['type']) && is_string($_POST['type']) ? $_POST['type'] : 'temporary';
            $done = $dashboard->blockIp($ip, $reason, $duration, $type);
        }

        if ($done) {
            $dashboard->rotateCsrfToken();
        }

        $result = $done ? ($action === 'block' ? 'blocked' : 'unblocked') : 'invalid-ip';
        header('Location: ' . $self . '?msg=' . $result, true, 303);
        exit;
    }
}

$authenticated = $dashboard->isAuthenticated();
$stats = $authenticated ? $dashboard->getStats() : [];
$blocks = $authenticated ? $dashboard->getActiveBlocks() : [];
$auditLog = $authenticated ? $dashboard->recentAuditLog(20) : [];
$totpEnabled = $dashboard->isTotpEnabled();
$allowlistEnabled = $access->isEnabled();
$csrf = $dashboard->csrfToken();

$esc = static function (string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
};
$intStat = static function (mixed $value): int {
    return is_int($value) ? $value : (is_numeric($value) ? (int) $value : 0);
};
$strStat = static function (mixed $value, string $default): string {
    return is_string($value) && $value !== '' ? $value : $default;
};
$textValue = static function (mixed $value, string $default = ''): string {
    return is_string($value) ? $value : $default;
};
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>PHP-Shield Admin</title>
    <style>
        :root { --bg: #f7fafc; --card: #fff; --primary: #2b6cb0; --danger: #c53030; }
        body { font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: var(--bg); color: #1a202c; }
        .container { max-width: 1200px; margin: 2rem auto; background: var(--card); padding: 2rem; border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,.08); }
        h1 { color: #1a365d; margin-top: 0; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        th, td { padding: .75rem 1rem; text-align: left; border-bottom: 1px solid #e2e8f0; }
        th { background: #edf2f7; font-weight: 600; }
        .btn { padding: .5rem 1rem; border: none; border-radius: 6px; cursor: pointer; font-size: .9rem; }
        .btn-danger { background: var(--danger); color: #fff; }
        .btn-primary { background: var(--primary); color: #fff; }
        .btn-secondary { background: #718096; color: #fff; }
        .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin: 1.5rem 0; }
        .stat { background: #ebf8ff; padding: 1rem; border-radius: 8px; }
        .stat strong { display: block; font-size: .85rem; color: #2c5282; }
        .stat span { font-size: 1.4rem; font-weight: 700; }
        form.inline { display: inline; }
        input, select { padding: .45rem .6rem; border: 1px solid #cbd5e0; border-radius: 4px; }
        .manual-block { background: #f7fafc; padding: 1rem; border-radius: 8px; margin: 1.5rem 0; }
        pre { background: #1a202c; color: #e2e8f0; padding: 1rem; border-radius: 8px; overflow: auto; font-size: .85rem; }
        .alert { padding: .75rem 1rem; border-radius: 8px; margin: 1rem 0; }
        .alert-error { background: #fff5f5; color: #9b2c2c; border: 1px solid #feb2b2; }
        .alert-notice { background: #f0fff4; color: #22543d; border: 1px solid #9ae6b4; }
        .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
    </style>
</head>
<body>
<div class="container">
    <h1>PHP-Shield Admin Dashboard</h1>

    <?php if ($error !== ''): ?>
        <div class="alert alert-error"><?= $esc($error) ?></div>
    <?php endif; ?>
    <?php if ($notice !== ''): ?>
        <div class="alert alert-notice"><?= $esc($notice) ?></div>
    <?php endif; ?>
    <?php if (!$allowlistEnabled): ?>
        <div class="alert alert-error">
            The admin IP allowlist is disabled. Set <code>admin.allowed_ips</code> to restrict this panel to known networks.
        </div>
    <?php endif; ?>

    <?php if (!$authenticated): ?>
        <h2>Login</h2>
        <form method="post">
            <input type="hidden" name="action" value="login">
            <input type="hidden" name="csrf_token" value="<?= $esc($csrf) ?>">
            <label class="sr-only" for="login-username">Username</label>
            <input id="login-username" type="text" name="username" placeholder="Username" required autocomplete="username">
            <label class="sr-only" for="login-password">Password</label>
            <input id="login-password" type="password" name="password" placeholder="Password" required autocomplete="current-password">
            <?php if ($totpEnabled): ?>
                <label class="sr-only" for="login-totp">Authenticator code</label>
                <input id="login-totp" type="text" name="totp_code" placeholder="Authenticator code" required inputmode="numeric"
                       pattern="[0-9]{6}" autocomplete="one-time-code">
            <?php endif; ?>
            <button class="btn btn-primary" type="submit">Login</button>
        </form>
        <p><small>Set <code>admin.password_hash</code> in config. Generate with:<br>
            <code>php -r "echo password_hash('your-secret', PASSWORD_DEFAULT);"</code></small></p>
    <?php else: ?>
        <form method="post" style="float:right">
            <input type="hidden" name="action" value="logout">
            <input type="hidden" name="csrf_token" value="<?= $esc($csrf) ?>">
            <button class="btn btn-secondary" type="submit">Logout</button>
        </form>

        <div class="stats">
            <div class="stat"><strong>Active Blocks</strong><span><?= $intStat($stats['active_blocks'] ?? 0) ?></span></div>
            <div class="stat"><strong>Permanent</strong><span><?= $intStat($stats['permanent_blocks'] ?? 0) ?></span></div>
            <div class="stat"><strong>Incidents (24h)</strong><span><?= $intStat($stats['incidents_24h'] ?? 0) ?></span></div>
            <div class="stat"><strong>High Severity (7d)</strong><span><?= $intStat($stats['high_severity_7d'] ?? 0) ?></span></div>
            <div class="stat"><strong>Mode</strong><span><?= $esc($strStat($stats['mode'] ?? null, 'monitor')) ?></span></div>
            <div class="stat"><strong>Rate Limiter</strong><span><?= $esc($strStat($stats['rate_limiter'] ?? null, 'database')) ?></span></div>
        </div>

        <div class="manual-block">
            <h3>Manual Block</h3>
            <form method="post">
                <input type="hidden" name="action" value="block">
                <input type="hidden" name="csrf_token" value="<?= $esc($csrf) ?>">
                <label class="sr-only" for="block-ip">IP address</label>
                <input id="block-ip" type="text" name="ip" placeholder="IP address" required pattern="^[0-9a-fA-F:.]+$">
                <label class="sr-only" for="block-reason">Reason</label>
                <input id="block-reason" type="text" name="reason" placeholder="Reason" value="Manual block">
                <label class="sr-only" for="block-duration">Duration in seconds</label>
                <input id="block-duration" type="number" name="duration" value="3600" min="0" style="width:100px"> sec
                <label class="sr-only" for="block-type">Block type</label>
                <select id="block-type" name="type">
                    <option value="temporary">Temporary</option>
                    <option value="permanent">Permanent</option>
                </select>
                <button class="btn btn-danger" type="submit">Block</button>
            </form>
        </div>

        <h2>Active IP Blocks</h2>
        <?php if ($blocks === []): ?>
            <p>No active blocks.</p>
        <?php else: ?>
            <table>
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Type</th>
                        <th>Reason</th>
                        <th>Expires</th>
                        <th>Created</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($blocks as $block): ?>
                        <tr>
                            <td><code><?= $esc($textValue($block['ip_address'] ?? null)) ?></code></td>
                            <td><?= $esc($textValue($block['block_type'] ?? null)) ?></td>
                            <td><?= $esc($textValue($block['reason'] ?? null)) ?></td>
                            <td><?= $esc($textValue($block['expires_at'] ?? null, 'Never')) ?></td>
                            <td><?= $esc($textValue($block['created_at'] ?? null)) ?></td>
                            <td>
                                <form method="post" class="inline">
                                    <input type="hidden" name="action" value="unblock">
                                    <input type="hidden" name="csrf_token" value="<?= $esc($csrf) ?>">
                                    <input type="hidden" name="ip" value="<?= $esc($textValue($block['ip_address'] ?? null)) ?>">
                                    <button class="btn btn-danger" type="submit">Unblock</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>

        <h2>Admin Audit Log</h2>
        <?php if ($auditLog === []): ?>
            <p>No admin actions recorded.</p>
        <?php else: ?>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>IP</th>
                        <th>Event</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($auditLog as $entry): ?>
                        <tr>
                            <td><?= $esc($textValue($entry['occurred_at'] ?? null)) ?></td>
                            <td><code><?= $esc($textValue($entry['ip_address'] ?? ($entry['ip'] ?? null))) ?></code></td>
                            <td><?= $esc($textValue($entry['incident_type'] ?? ($entry['type'] ?? null))) ?></td>
                            <td><?= $esc($textValue($entry['description'] ?? null)) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>

        <h2>Current Configuration</h2>
        <p><small>Credentials are masked. Edit <code>config/default.php</code> to change values.</small></p>
        <pre><?= $esc((string) json_encode($dashboard->getSafeConfig(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)) ?></pre>
    <?php endif; ?>
</div>
</body>
</html>
