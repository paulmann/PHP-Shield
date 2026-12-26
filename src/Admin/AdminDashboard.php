<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Admin;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\RateLimiting\RateLimiterInterface;
use Deynekin\PhpShield\RateLimiting\StrictRateLimiterInterface;
use Deynekin\PhpShield\Storage\AdminLoginStoreInterface;
use Deynekin\PhpShield\Storage\BlockStoreInterface;
use Deynekin\PhpShield\Storage\TotpReplayStoreInterface;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\PayloadRedactor;
use Deynekin\PhpShield\Support\Totp;
use Deynekin\PhpShield\ThreatIntel\BreachedPasswordChecker;
use Throwable;

/**
 * Admin dashboard helper for authentication and management actions.
 *
 * State changing actions must be paired with validateCsrfToken(); the shipped
 * dashboard at public/admin/index.php already does this.
 */
final class AdminDashboard
{
    private const SESSION_AUTH = 'php_shield_admin_authenticated';
    private const SESSION_USER = 'php_shield_admin_user';
    private const SESSION_TIME = 'php_shield_admin_login_time';
    private const SESSION_CSRF = 'php_shield_admin_csrf';
    private const SESSION_FAILURES = 'php_shield_admin_failures';
    private const SESSION_LOCKED = 'php_shield_admin_locked_until';

    private const MAX_FAILURES = 5;
    private const LOCKOUT_SECONDS = 300;
    private const DEFAULT_LOGIN_LIMIT = 5;
    private const DEFAULT_LOGIN_WINDOW = 300;
    private const DEFAULT_BLOCK_DURATION = 3600;
    private const BLOCK_TYPES = ['temporary', 'permanent'];

    private readonly Config $config;

    private readonly SessionInterface $session;

    private string $lastAuthError = '';

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private readonly BlockStoreInterface $blockStore,
        array $config = [],
        ?SessionInterface $session = null,
        private readonly ?RateLimiterInterface $rateLimiter = null,
        private readonly ?string $clientIp = null,
        private readonly ?BreachedPasswordChecker $breachedPasswordChecker = null
    ) {
        $this->config = Config::fromArray($config);
        $this->validateTotpConfiguration();

        if ($this->config->nestedBool('admin.reject_breached_passwords', false) && $this->breachedPasswordChecker === null) {
            error_log(
                'PHP-Shield AdminDashboard: admin.reject_breached_passwords is enabled '
                . 'but no BreachedPasswordChecker was provided; the breach check is skipped.'
            );
        }

        if ($session instanceof SessionInterface) {
            $this->session = $session;

            return;
        }

        $options = [
            'name' => $this->config->nestedString('admin.session_name', 'php_shield_admin'),
            'samesite' => $this->config->nestedString('admin.cookie_samesite', 'Strict'),
        ];

        /** @var mixed $secure */
        $secure = $this->config->raw('admin.cookie_secure');

        if (is_bool($secure)) {
            $options['secure'] = $secure;
        }

        $this->session = new NativeSession($options);
    }

    public function isAuthenticated(): bool
    {
        if (!$this->adminEnabled() || $this->session->get(self::SESSION_AUTH) !== true) {
            return false;
        }

        $timeout = $this->config->nestedInt('admin.session_timeout', 3600);

        if ($timeout > 0) {
            $startedAt = $this->session->get(self::SESSION_TIME);

            if (!is_int($startedAt) || (time() - $startedAt) > $timeout) {
                $this->logout();

                return false;
            }
        }

        return true;
    }

    public function authenticate(string $username, string $password, ?string $totpCode = null): bool
    {
        $this->lastAuthError = '';

        if (!$this->adminEnabled()) {
            $this->lastAuthError = 'disabled';

            return false;
        }

        $lockoutState = $this->lockoutState();

        if ($lockoutState === 'state_unavailable') {
            $this->lastAuthError = 'auth_state_unavailable';
            $this->auditLoginFailure($username, 'auth_state_unavailable');

            return false;
        }

        if ($lockoutState === 'locked') {
            $this->lastAuthError = 'locked';

            return false;
        }

        if (!$this->consumeLoginAttempt()) {
            if ($this->lastAuthError === '') {
                $this->lastAuthError = 'rate_limited';
            }
            $this->auditLoginFailure($username, $this->lastAuthError);

            return false;
        }

        $expectedUser = $this->config->nestedString('admin.username', 'admin');
        $expectedHash = $this->config->nestedString('admin.password_hash', '');

        if ($expectedHash === '') {
            $this->registerFailure();
            $this->lastAuthError = 'disabled';

            return false;
        }

        $userMatches = hash_equals($expectedUser, $username);
        $passwordMatches = password_verify($password, $expectedHash);
        $totpSecret = $this->totpSecret();

        if (!$userMatches || !$passwordMatches) {
            return $this->rejectInvalidCredentials($username);
        }

        if ($totpSecret !== '') {
            $counter = is_string($totpCode) ? Totp::verifyWithCounter($totpSecret, $totpCode) : null;

            if ($counter === null || !$this->claimTotpCounter($totpSecret, $counter)) {
                return $this->rejectInvalidCredentials($username);
            }
        }

        if ($this->config->nestedBool('admin.reject_breached_passwords', false)
            && $this->breachedPasswordChecker instanceof BreachedPasswordChecker
            && $this->breachedPasswordChecker->isBreached($password) === true
        ) {
            $this->registerFailure();
            $this->lastAuthError = 'breached_password';
            $this->auditLoginFailure($username, 'breached_password');

            return false;
        }

        if ($this->blockStore instanceof AdminLoginStoreInterface) {
            try {
                $this->blockStore->clearAdminLoginFailures($this->adminLoginKey());
            } catch (Throwable $exception) {
                error_log('PHP-Shield AdminDashboard: could not clear the persistent login failure counter: ' . $exception->getMessage());
                $this->lastAuthError = 'auth_state_unavailable';

                return false;
            }
        }

        $this->session->regenerate(true);
        $this->session->set(self::SESSION_AUTH, true);
        $this->session->set(self::SESSION_USER, $expectedUser);
        $this->session->set(self::SESSION_TIME, time());
        $this->session->set(self::SESSION_CSRF, self::newToken());
        $this->session->remove(self::SESSION_FAILURES);
        $this->session->remove(self::SESSION_LOCKED);
        $this->audit('login_success', 'Admin login succeeded', ['username' => $expectedUser]);

        return true;
    }

    public function getLastAuthError(): string
    {
        return $this->lastAuthError;
    }

    public function isTotpEnabled(): bool
    {
        return $this->totpSecret() !== '';
    }

    public function logout(): void
    {
        $wasAuthenticated = $this->session->get(self::SESSION_AUTH) === true;
        /** @var mixed $user */
        $user = $this->session->get(self::SESSION_USER);
        $this->session->destroy();

        if ($wasAuthenticated) {
            $this->audit('logout', 'Admin logged out', is_string($user) ? ['username' => $user] : []);
        }
    }

    /**
     * Current anti-CSRF token, created on first use.
     */
    public function csrfToken(): string
    {
        /** @var mixed $token */
        $token = $this->session->get(self::SESSION_CSRF);

        if (!is_string($token) || strlen($token) < 32) {
            $token = self::newToken();
            $this->session->set(self::SESSION_CSRF, $token);
        }

        return $token;
    }

    public function rotateCsrfToken(): string
    {
        $token = self::newToken();
        $this->session->set(self::SESSION_CSRF, $token);

        return $token;
    }

    public function validateCsrfToken(?string $token): bool
    {
        if (!is_string($token) || $token === '') {
            return false;
        }

        /** @var mixed $expected */
        $expected = $this->session->get(self::SESSION_CSRF);

        return is_string($expected) && $expected !== '' && hash_equals($expected, $token);
    }

    /**
     * Seconds left in the brute-force lockout, 0 when not locked out.
     */
    public function getLockoutRemaining(): int
    {
        $sessionRemaining = $this->sessionLockoutRemaining();
        $serverRemaining = $this->serverLockoutRemaining();

        return max($sessionRemaining, $serverRemaining ?? 0);
    }

    private function sessionLockoutRemaining(): int
    {
        $lockedUntil = $this->session->get(self::SESSION_LOCKED);

        if (!is_int($lockedUntil)) {
            return 0;
        }

        return max(0, $lockedUntil - time());
    }

    private function serverLockoutRemaining(): ?int
    {
        if (!$this->blockStore instanceof AdminLoginStoreInterface) {
            return 0;
        }

        try {
            return max(0, $this->blockStore->adminLoginLockoutRemaining($this->adminLoginKey()));
        } catch (Throwable $exception) {
            error_log('PHP-Shield AdminDashboard: persistent login guard unavailable: ' . $exception->getMessage());

            return null;
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function getStats(): array
    {
        return array_merge($this->blockStore->getStats(), [
            'mode' => $this->config->mode(),
            'rules_enabled' => count($this->config->stringList('enabled_rules')),
            'rate_limiter' => $this->config->string('rate_limiter', 'database'),
        ]);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getActiveBlocks(): array
    {
        return $this->blockStore->getActiveBlocks(200);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function recentAuditLog(int $limit = 50): array
    {
        $limit = max(1, min(200, $limit));
        $rows = [];

        foreach ($this->blockStore->getRecentIncidents(500) as $row) {
            /** @var mixed $incidentType */
            $incidentType = $row['incident_type'] ?? null;
            /** @var mixed $shortType */
            $shortType = $row['type'] ?? null;
            $type = is_string($incidentType)
                ? $incidentType
                : (is_string($shortType) ? $shortType : null);

            if ($type === null || !str_starts_with($type, 'admin_')) {
                continue;
            }

            $rows[] = $row;

            if (count($rows) >= $limit) {
                break;
            }
        }

        return $rows;
    }

    /**
     * Configuration with credentials masked, safe to render in a browser.
     *
     * @return array<array-key, mixed>
     */
    public function getSafeConfig(): array
    {
        return PayloadRedactor::redact($this->config->all());
    }

    public function unblockIp(string $ip): bool
    {
        if (!$this->isAuthenticated() || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        $this->blockStore->unblock($ip);
        $this->audit('unblock', "Admin unblocked {$ip}", ['target_ip' => $ip], 'medium');

        return true;
    }

    public function blockIp(string $ip, string $reason, int $duration = 3600, string $type = 'temporary'): bool
    {
        if (!$this->isAuthenticated() || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        if (!in_array($type, self::BLOCK_TYPES, true)) {
            $type = 'temporary';
        }

        $reason = mb_substr(trim($reason) !== '' ? $reason : 'Manual block', 0, 255);
        $effectiveDuration = null;

        if ($type === 'permanent') {
            $this->blockStore->block($ip, $reason, null, 'permanent');
        } else {
            $effectiveDuration = $duration > 0 ? $duration : self::DEFAULT_BLOCK_DURATION;
            $this->blockStore->block($ip, $reason, $effectiveDuration, 'temporary');
        }

        $this->audit(
            'block',
            "Admin blocked {$ip}",
            ['target_ip' => $ip, 'reason' => $reason, 'duration' => $effectiveDuration, 'type' => $type],
            'medium'
        );

        return true;
    }

    private function adminEnabled(): bool
    {
        return $this->config->nestedBool('admin.enabled', false);
    }

    private function totpSecret(): string
    {
        return trim($this->config->nestedString('admin.totp_secret', ''));
    }

    private function validateTotpConfiguration(): void
    {
        $raw = $this->config->raw('admin.totp_secret');

        if ($raw === null || $raw === '') {
            return;
        }

        if (!is_string($raw)) {
            throw new ConfigurationException("Configuration key 'admin.totp_secret' must be a string.");
        }

        $secret = trim($raw);

        if ($secret !== '') {
            Totp::assertValidSecret($secret);
        }
    }

    private function consumeLoginAttempt(): bool
    {
        if (!$this->rateLimiter instanceof RateLimiterInterface) {
            return true;
        }

        $limit = max(1, $this->config->nestedInt('admin.login_limit', self::DEFAULT_LOGIN_LIMIT));
        $window = max(1, $this->config->nestedInt('admin.login_window', self::DEFAULT_LOGIN_WINDOW));
        $key = 'admin_login:' . $this->clientKey();

        try {
            if ($this->rateLimiter instanceof StrictRateLimiterInterface) {
                return $this->rateLimiter->allowStrict($key, $limit, $window);
            }

            return $this->rateLimiter->allow($key, $limit, $window);
        } catch (Throwable $exception) {
            error_log('PHP-Shield AdminDashboard: admin login rate limiter failed; denying login: ' . $exception->getMessage());
            $this->lastAuthError = 'rate_limiter_unavailable';

            return false;
        }
    }

    private function lockoutState(): string
    {
        if ($this->sessionLockoutRemaining() > 0) {
            return 'locked';
        }

        $serverRemaining = $this->serverLockoutRemaining();

        if ($serverRemaining === null) {
            return 'state_unavailable';
        }

        return $serverRemaining > 0 ? 'locked' : '';
    }

    private function registerFailure(): void
    {
        /** @var mixed $failures */
        $failures = $this->session->get(self::SESSION_FAILURES);
        $count = is_int($failures) ? $failures + 1 : 1;

        if ($count >= self::MAX_FAILURES) {
            $this->session->set(self::SESSION_LOCKED, time() + self::LOCKOUT_SECONDS);
            $this->session->remove(self::SESSION_FAILURES);
        } else {
            $this->session->set(self::SESSION_FAILURES, $count);
        }

        if ($this->blockStore instanceof AdminLoginStoreInterface) {
            $key = $this->adminLoginKey();

            try {
                $serverFailures = $this->blockStore->recordAdminLoginFailure($key, self::LOCKOUT_SECONDS);

                if ($serverFailures >= self::MAX_FAILURES) {
                    $this->blockStore->lockAdminLogin($key, self::LOCKOUT_SECONDS);
                    $this->session->set(self::SESSION_LOCKED, time() + self::LOCKOUT_SECONDS);
                    $this->session->remove(self::SESSION_FAILURES);
                }
            } catch (Throwable $exception) {
                error_log('PHP-Shield AdminDashboard: could not persist the login failure counter: ' . $exception->getMessage());
            }
        }
    }

    private function rejectInvalidCredentials(string $username): bool
    {
        $this->registerFailure();
        $this->lastAuthError = 'invalid_credentials';
        $this->auditLoginFailure($username, 'invalid_credentials');

        return false;
    }

    private function claimTotpCounter(string $secret, int $counter): bool
    {
        if ($this->blockStore instanceof TotpReplayStoreInterface) {
            try {
                return $this->blockStore->claimTotpCounter($secret, $counter);
            } catch (Throwable $exception) {
                error_log('PHP-Shield AdminDashboard: TOTP replay store unavailable; denying login: ' . $exception->getMessage());

                return false;
            }
        }

        $sessionKey = 'php_shield_admin_totp_used_' . hash('sha256', $secret);
        /** @var mixed $lastUsed */
        $lastUsed = $this->session->get($sessionKey);

        if (is_int($lastUsed) && $counter <= $lastUsed) {
            return false;
        }

        $this->session->set($sessionKey, $counter);

        return true;
    }

    private function clientKey(): string
    {
        return is_string($this->clientIp) && $this->clientIp !== '' ? $this->clientIp : 'unknown';
    }

    private function adminLoginKey(): string
    {
        return 'admin_login:' . $this->clientKey();
    }

    private function auditLoginFailure(string $username, string $reason): void
    {
        $ip = is_string($this->clientIp) ? $this->clientIp : '';

        if ($ip !== '') {
            try {
                if ($this->blockStore->countIncidents($ip, 60) >= 10) {
                    return;
                }
            } catch (Throwable $exception) {
                error_log('PHP-Shield AdminDashboard: incident count failed during login audit: ' . $exception->getMessage());
            }
        }

        $this->audit(
            'login_failed',
            'Admin login failed',
            ['username' => mb_substr($username, 0, 64), 'reason' => $reason],
            'medium'
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    private function audit(string $action, string $description, array $context = [], string $severity = 'low'): void
    {
        $ip = is_string($this->clientIp) ? $this->clientIp : '';

        $context['action'] = $action;

        if ($ip !== '') {
            $context['client_ip'] = $ip;
        }

        try {
            $this->blockStore->logIncident(
                $ip !== '' ? $ip : '0.0.0.0',
                null,
                'admin_' . $action,
                $description,
                $severity,
                $context
            );
        } catch (Throwable $exception) {
            error_log('PHP-Shield AdminDashboard audit: ' . $exception->getMessage());
        }
    }

    public static function safeRedirectPath(string $requestUri): string
    {
        if ($requestUri === '' || $requestUri[0] !== '/' || str_starts_with($requestUri, '//')
            || str_contains($requestUri, '\\') || preg_match('/[\x00-\x1F\x7F]/', $requestUri) === 1
            || preg_match('/%(?:2f|5c|00|0d|0a|2e)/i', $requestUri) === 1
            || preg_match('#(?:^|/)\.\.(?:/|$|\?)#', $requestUri) === 1
        ) {
            return './';
        }

        $path = parse_url($requestUri, PHP_URL_PATH);

        if (!is_string($path) || $path === '' || $path[0] !== '/' || str_starts_with($path, '//')
            || str_contains($path, '\\') || str_contains($path, '//')
            || preg_match('#(?:^|/)\.\.(?:/|$)#', $path) === 1
        ) {
            return './';
        }

        return $path;
    }

    private static function newToken(): string
    {
        return bin2hex(random_bytes(32));
    }
}
