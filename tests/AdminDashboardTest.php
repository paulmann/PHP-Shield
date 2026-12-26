<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Admin\AdminDashboard;
use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Support\Totp;
use Deynekin\PhpShield\Tests\Support\FakeRateLimiter;
use Deynekin\PhpShield\Tests\Support\FakeSession;
use Deynekin\PhpShield\Tests\Support\FakeTransport;
use Deynekin\PhpShield\Tests\Support\InMemoryBlockStore;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationCache;
use Deynekin\PhpShield\ThreatIntel\BreachedPasswordChecker;
use PHPUnit\Framework\TestCase;

class AdminDashboardTest extends TestCase
{
    /** @psalm-suppress PropertyNotSetInConstructor */
    private InMemoryBlockStore $store;

    /** @psalm-suppress PropertyNotSetInConstructor */
    private FakeSession $session;

    #[\Override]
    protected function setUp(): void
    {
        $this->store = new InMemoryBlockStore();
        $this->session = new FakeSession();
    }

    public function testAuthenticatesWithCorrectCredentials(): void
    {
        $dashboard = $this->dashboard();

        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));
        $this->assertTrue($dashboard->isAuthenticated());
    }

    public function testRejectsWrongPassword(): void
    {
        $dashboard = $this->dashboard();

        $this->assertFalse($dashboard->authenticate('admin', 'wrong'));
        $this->assertFalse($dashboard->isAuthenticated());
    }

    public function testRejectsLoginWhenPasswordHashIsEmpty(): void
    {
        $dashboard = $this->dashboard(['admin' => $this->adminConfig(['password_hash' => ''])]);

        $this->assertFalse($dashboard->authenticate('admin', 'anything'));
    }

    public function testLocksOutAfterFiveFailures(): void
    {
        $dashboard = $this->dashboard();

        for ($attempt = 0; $attempt < 5; $attempt++) {
            $this->assertFalse($dashboard->authenticate('admin', 'wrong'));
        }

        $this->assertGreaterThan(0, $dashboard->getLockoutRemaining());
        // Even the correct password is refused while the lockout is active.
        $this->assertFalse($dashboard->authenticate('admin', 'correct horse'));
    }

    public function testLockoutSurvivesSessionDrop(): void
    {
        $dashboard = $this->dashboard([], '203.0.113.5');

        for ($attempt = 0; $attempt < 5; $attempt++) {
            $this->assertFalse($dashboard->authenticate('admin', 'wrong'));
        }

        $this->assertGreaterThan(0, $this->store->adminLoginLockoutRemaining('admin_login:203.0.113.5'));

        // A fresh session with no cookies must still hit the server-side lock.
        $fresh = new AdminDashboard($this->store, $this->dashboardConfig(), new FakeSession(), null, '203.0.113.5');
        $this->assertGreaterThan(0, $fresh->getLockoutRemaining());
        $this->assertFalse($fresh->authenticate('admin', 'correct horse'));
        $this->assertSame('locked', $fresh->getLastAuthError());
    }

    public function testCsrfTokenIsStableAndRotates(): void
    {
        $dashboard = $this->dashboard();

        $token = $dashboard->csrfToken();
        $this->assertSame($token, $dashboard->csrfToken());
        $this->assertNotSame($token, $dashboard->rotateCsrfToken());
    }

    public function testValidatesOnlyTheCurrentToken(): void
    {
        $dashboard = $this->dashboard();
        $token = $dashboard->csrfToken();

        $this->assertTrue($dashboard->validateCsrfToken($token));
        $this->assertFalse($dashboard->validateCsrfToken(null));
        $this->assertFalse($dashboard->validateCsrfToken(''));
        $this->assertFalse($dashboard->validateCsrfToken('deadbeef'));

        $dashboard->rotateCsrfToken();
        $this->assertFalse($dashboard->validateCsrfToken($token));
    }

    public function testSafeConfigMasksCredentials(): void
    {
        $dashboard = $this->dashboard();

        $safe = $dashboard->getSafeConfig();
        $admin = $safe['admin'] ?? null;
        $redis = $safe['redis'] ?? null;
        $this->assertIsArray($admin);
        $this->assertIsArray($redis);
        $this->assertSame('[REDACTED]', $admin['password_hash'] ?? null);
        $this->assertSame('[REDACTED]', $redis['password'] ?? null);
    }

    public function testExpiredSessionIsNotAuthenticated(): void
    {
        $this->session->set('php_shield_admin_authenticated', true);
        $this->session->set('php_shield_admin_login_time', time() - 7200);

        $dashboard = $this->dashboard(['admin' => $this->adminConfig(['session_timeout' => 3600])]);

        $this->assertFalse($dashboard->isAuthenticated());
    }

    public function testDisabledAdminRefusesEverything(): void
    {
        $dashboard = $this->dashboard(['admin' => $this->adminConfig(['enabled' => false])]);

        $this->assertFalse($dashboard->authenticate('admin', 'correct horse'));
        $this->assertFalse($dashboard->isAuthenticated());
    }

    public function testBlockAndUnblockValidateTheAddress(): void
    {
        $dashboard = $this->dashboard();
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));

        $this->assertFalse($dashboard->blockIp('not-an-ip', 'test'));
        $this->assertTrue($dashboard->blockIp('198.51.100.7', 'test', 60));
        $this->assertTrue($this->store->isBlocked('198.51.100.7'));

        $this->assertFalse($dashboard->unblockIp('not-an-ip'));
        $this->assertTrue($dashboard->unblockIp('198.51.100.7'));
        $this->assertFalse($this->store->isBlocked('198.51.100.7'));
    }

    public function testUnauthenticatedDashboardCannotBlockOrUnblock(): void
    {
        $dashboard = $this->dashboard();
        $this->store->block('198.51.100.8', 'existing', null, 'temporary');

        $this->assertFalse($dashboard->blockIp('198.51.100.7', 'test', 60));
        $this->assertFalse($this->store->isBlocked('198.51.100.7'));
        $this->assertFalse($dashboard->unblockIp('198.51.100.8'));
        $this->assertTrue($this->store->isBlocked('198.51.100.8'));
    }

    public function testInvalidBlockTypeFallsBackToTemporary(): void
    {
        $dashboard = $this->dashboard();
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));

        $dashboard->blockIp('198.51.100.9', 'test', 60, 'forever');

        $this->assertSame('temporary', $this->store->blocks['198.51.100.9']['type']);
    }

    public function testTemporaryBlockWithZeroDurationGetsDefaultLifetime(): void
    {
        $dashboard = $this->dashboard();
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));

        $dashboard->blockIp('198.51.100.10', 'test', 0, 'temporary');

        $expiresAt = $this->store->blocks['198.51.100.10']['expiresAt'];

        $this->assertIsInt($expiresAt);
        $this->assertGreaterThan(time() + 3500, $expiresAt);
    }

    public function testPermanentBlockHasNoExpiry(): void
    {
        $dashboard = $this->dashboard();
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));

        $dashboard->blockIp('198.51.100.11', 'test', 0, 'permanent');

        $this->assertNull($this->store->blocks['198.51.100.11']['expiresAt']);
        $this->assertSame('permanent', $this->store->blocks['198.51.100.11']['type']);
    }

    public function testSafeRedirectPathRejectsExternalAndObfuscatedTargets(): void
    {
        $this->assertSame('./', AdminDashboard::safeRedirectPath(''));
        $this->assertSame('/admin/', AdminDashboard::safeRedirectPath('/admin/?tab=blocks'));
        $this->assertSame('./', AdminDashboard::safeRedirectPath('//evil.example/'));
        $this->assertSame('./', AdminDashboard::safeRedirectPath('/\\evil.example/'));
        $this->assertSame('./', AdminDashboard::safeRedirectPath("/admin/\r\nLocation: https://evil.example"));
        $this->assertSame('./', AdminDashboard::safeRedirectPath('/%2f%2fevil.example'));
        $this->assertSame('./', AdminDashboard::safeRedirectPath('/..//evil.example'));
        $this->assertSame('./', AdminDashboard::safeRedirectPath('/%2e%2e//evil.example'));
        $this->assertSame('./', AdminDashboard::safeRedirectPath('https://evil.example/'));
    }

    public function testRequiredTotpCodeIsEnforced(): void
    {
        $secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        $dashboard = $this->dashboard([
            'admin' => $this->adminConfig(['totp_secret' => $secret]),
        ]);

        $this->assertTrue($dashboard->isTotpEnabled());
        $this->assertFalse($dashboard->authenticate('admin', 'correct horse'));
        $this->assertSame('invalid_credentials', $dashboard->getLastAuthError());

        $code = Totp::code($secret);
        $this->assertNotNull($code);
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse', $code));
    }

    public function testTotpCodeCannotBeReplayedAcrossSessions(): void
    {
        $secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        $config = $this->dashboardConfig(['admin' => $this->adminConfig(['totp_secret' => $secret])]);
        $dashboard = new AdminDashboard($this->store, $config, $this->session, null, '203.0.113.5');
        $code = Totp::code($secret);
        $this->assertNotNull($code);
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse', $code));

        $fresh = new AdminDashboard($this->store, $config, new FakeSession(), null, '203.0.113.5');
        $this->assertFalse($fresh->authenticate('admin', 'correct horse', $code));

        $nextCode = Totp::code($secret, time() + 30);
        $this->assertNotNull($nextCode);
        $this->assertTrue($fresh->authenticate('admin', 'correct horse', $nextCode));
        $this->assertGreaterThan(0, $this->store->lastUsedTotpCounter($secret) ?? 0);
    }

    public function testWrongPasswordDoesNotConsumeTheTotpCounter(): void
    {
        $secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        $dashboard = $this->dashboard(
            ['admin' => $this->adminConfig(['totp_secret' => $secret])],
            '203.0.113.5'
        );
        $code = Totp::code($secret);
        $this->assertNotNull($code);
        $this->assertFalse($dashboard->authenticate('admin', 'wrong password', $code));
        $this->assertNull($this->store->lastUsedTotpCounter($secret));
        $this->assertTrue($dashboard->authenticate('admin', 'correct horse', $code));
    }

    public function testInvalidTotpSecretFailsAtConstruction(): void
    {
        $this->expectException(ConfigurationException::class);

        new AdminDashboard(
            $this->store,
            $this->dashboardConfig(['admin' => $this->adminConfig(['totp_secret' => 'not-base32!'])]),
            $this->session
        );
    }

    public function testTooShortTotpSecretFailsAtConstruction(): void
    {
        $this->expectException(ConfigurationException::class);

        new AdminDashboard(
            $this->store,
            $this->dashboardConfig(['admin' => $this->adminConfig(['totp_secret' => 'ABCDEFGHIJKLMNOP'])]),
            $this->session
        );
    }

    public function testLoginRateLimitIsAppliedByIp(): void
    {
        $limiter = new FakeRateLimiter(false);
        $dashboard = $this->dashboardWithRateLimiter($limiter, '203.0.113.5');

        $this->assertFalse($dashboard->authenticate('admin', 'correct horse'));
        $this->assertSame('rate_limited', $dashboard->getLastAuthError());
        $this->assertSame(1, $limiter->calls);
    }

    public function testRateLimiterOutageDeniesAdminLoginAndLogsIt(): void
    {
        $limiter = new FakeRateLimiter();
        $limiter->failure = new \RuntimeException('rate limiter backend down');
        $dashboard = $this->dashboardWithRateLimiter($limiter, '203.0.113.5');
        $logFile = (string) tempnam(sys_get_temp_dir(), 'php-shield-admin-log-');
        $previousLog = ini_get('error_log');
        ini_set('error_log', $logFile);

        try {
            $this->assertFalse($dashboard->authenticate('admin', 'correct horse'));
            $this->assertSame('rate_limiter_unavailable', $dashboard->getLastAuthError());
            $this->assertStringContainsString(
                'denying login',
                (string) file_get_contents($logFile)
            );
        } finally {
            ini_set('error_log', is_string($previousLog) ? $previousLog : '');
            @unlink($logFile);
        }
    }

    public function testAdminActionsAreAudited(): void
    {
        $dashboard = $this->dashboard([], '203.0.113.5');

        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));
        $this->assertTrue($dashboard->blockIp('198.51.100.12', 'manual', 60));
        $this->assertTrue($dashboard->unblockIp('198.51.100.12'));
        $dashboard->logout();

        $types = array_map(
            static fn (array $incident): string => $incident['type'],
            $this->store->incidents
        );

        $this->assertContains('admin_login_success', $types);
        $this->assertContains('admin_block', $types);
        $this->assertContains('admin_unblock', $types);
        $this->assertContains('admin_logout', $types);

        $audit = $dashboard->recentAuditLog(10);
        $this->assertGreaterThanOrEqual(4, count($audit));
    }

    public function testFailedLoginIsAuditedAndReportsReason(): void
    {
        $dashboard = $this->dashboard([], '203.0.113.5');

        $this->assertFalse($dashboard->authenticate('admin', 'wrong'));
        $this->assertSame('invalid_credentials', $dashboard->getLastAuthError());
        $this->assertSame('admin_login_failed', $this->store->incidents[0]['type'] ?? null);
    }

    public function testBreachedPasswordIsRejectedWhenConfigured(): void
    {
        $hash = strtoupper(sha1('correct horse'));
        $transport = (new FakeTransport())->respond(200, substr($hash, 5) . ':42');
        $checker = new BreachedPasswordChecker($transport, new ArrayReputationCache());
        $config = $this->dashboardConfig([
            'admin' => $this->adminConfig(['reject_breached_passwords' => true]),
        ]);
        $dashboard = new AdminDashboard($this->store, $config, $this->session, null, '203.0.113.5', $checker);

        $this->assertFalse($dashboard->authenticate('admin', 'correct horse'));
        $this->assertSame('breached_password', $dashboard->getLastAuthError());
        $this->assertSame('admin_login_failed', $this->store->incidents[0]['type'] ?? null);
    }

    public function testBreachedPasswordCheckPassesWhenNotListed(): void
    {
        $transport = (new FakeTransport())->respond(200, str_repeat('A', 35) . ':0');
        $checker = new BreachedPasswordChecker($transport, new ArrayReputationCache());
        $config = $this->dashboardConfig([
            'admin' => $this->adminConfig(['reject_breached_passwords' => true]),
        ]);
        $dashboard = new AdminDashboard($this->store, $config, $this->session, null, '203.0.113.5', $checker);

        $this->assertTrue($dashboard->authenticate('admin', 'correct horse'));
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function dashboard(array $overrides = [], string $clientIp = ''): AdminDashboard
    {
        return new AdminDashboard($this->store, $this->dashboardConfig($overrides), $this->session, null, $clientIp);
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function dashboardConfig(array $overrides = []): array
    {
        return array_merge([
            'admin' => $this->adminConfig(),
            'mode' => 'monitor',
            'enabled_rules' => ['xss'],
            'rate_limiter' => 'database',
            'redis' => ['password' => 'redis-secret', 'host' => '127.0.0.1'],
        ], $overrides);
    }

    private function dashboardWithRateLimiter(FakeRateLimiter $limiter, string $clientIp): AdminDashboard
    {
        $config = [
            'admin' => $this->adminConfig(),
            'mode' => 'monitor',
            'enabled_rules' => ['xss'],
            'rate_limiter' => 'database',
            'redis' => ['password' => 'redis-secret', 'host' => '127.0.0.1'],
        ];

        return new AdminDashboard($this->store, $config, $this->session, $limiter, $clientIp);
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function adminConfig(array $overrides = []): array
    {
        return array_merge([
            'enabled' => true,
            'username' => 'admin',
            'password_hash' => password_hash('correct horse', PASSWORD_DEFAULT),
            'session_name' => 'php_shield_admin',
            'session_timeout' => 3600,
            'cookie_samesite' => 'Strict',
            'cookie_secure' => null,
        ], $overrides);
    }
}
