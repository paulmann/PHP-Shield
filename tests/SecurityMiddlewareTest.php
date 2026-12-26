<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Middleware\SecurityMiddleware;
use Deynekin\PhpShield\Tests\Support\InMemoryBlockStore;
use PHPUnit\Framework\TestCase;

class SecurityMiddlewareTest extends TestCase
{
    /** @psalm-suppress PropertyNotSetInConstructor */
    private InMemoryBlockStore $store;

    #[\Override]
    protected function setUp(): void
    {
        $this->store = new InMemoryBlockStore();
    }

    public function testTemporaryBlockCarriesSeverityAndExpiry(): void
    {
        $this->middleware()->blockIp('203.0.113.5', 'Scanner', SecurityMiddleware::SEVERITY_HIGH);

        $block = $this->store->blocks['203.0.113.5'];
        $expiresAt = $block['expiresAt'];

        $this->assertIsInt($expiresAt);
        $this->assertSame('temporary', $block['type']);
        $this->assertSame('high', $block['severity']);
        $remaining = $expiresAt - time();
        $this->assertGreaterThanOrEqual(14399, $remaining);
        $this->assertLessThanOrEqual(14400, $remaining);
        $this->assertTrue($this->middleware()->isIpBlocked('203.0.113.5'));
    }

    public function testExplicitTtlWinsOverSeverity(): void
    {
        $this->middleware()->blockIp('203.0.113.5', 'Short', SecurityMiddleware::SEVERITY_CRITICAL, 60);

        $expiresAt = $this->store->blocks['203.0.113.5']['expiresAt'];
        $this->assertIsInt($expiresAt);
        $remaining = $expiresAt - time();
        $this->assertGreaterThanOrEqual(59, $remaining);
        $this->assertLessThanOrEqual(60, $remaining);
    }

    public function testPermanentBlockHasNoExpiry(): void
    {
        $this->middleware()->blockPermanently('203.0.113.5', 'Manual decision');

        $this->assertNull($this->store->blocks['203.0.113.5']['expiresAt']);
        $this->assertTrue($this->store->isPermanentlyBlocked('203.0.113.5'));
    }

    public function testTrustedAddressIsNeverBlocked(): void
    {
        $middleware = $this->middleware(['trusted_ips' => ['10.0.0.0/8']]);

        $middleware->blockIp('10.1.2.3', 'should be ignored');

        $this->assertArrayNotHasKey('10.1.2.3', $this->store->blocks);
        $this->assertFalse($middleware->isIpBlocked('10.1.2.3'));
        $this->assertTrue($middleware->isTrustedIp('10.1.2.3'));
    }

    public function testUnblockValidatesTheAddress(): void
    {
        $middleware = $this->middleware();
        $middleware->blockIp('203.0.113.5', 'test');

        $this->assertFalse($middleware->unblockIp('not-an-ip'));
        $this->assertTrue($middleware->unblockIp('203.0.113.5'));
        $this->assertFalse($middleware->isIpBlocked('203.0.113.5'));
    }

    public function testIncidentSeverityIsNormalised(): void
    {
        $this->middleware()->recordIncident('203.0.113.5', 'test', 'desc', 'bogus');

        $this->assertSame('medium', $this->store->incidents[0]['severity']);
    }

    public function testIncidentWindowCounters(): void
    {
        $middleware = $this->middleware();
        $middleware->recordIncident('203.0.113.5', 'a', 'first');
        $middleware->recordIncident('203.0.113.5', 'b', 'second');

        $this->assertSame(2, $middleware->recentIncidentCount('203.0.113.5'));
        $this->assertCount(2, $middleware->recentIncidents());
    }

    public function testFailedAttemptCounters(): void
    {
        $middleware = $this->middleware();

        $this->assertSame(1, $middleware->recordFailedAttempt('203.0.113.5'));
        $this->assertSame(2, $middleware->recordFailedAttempt('203.0.113.5'));
        $this->assertSame(2, $middleware->failedAttempts('203.0.113.5'));

        $middleware->clearFailedAttempts('203.0.113.5');
        $this->assertSame(0, $middleware->failedAttempts('203.0.113.5'));
    }

    public function testCleanupAndStatsDelegateToTheStore(): void
    {
        $middleware = $this->middleware();
        $middleware->recordIncident('203.0.113.5', 'test', 'desc');

        $cleanup = $middleware->cleanup(30);

        $this->assertArrayHasKey('incidents', $cleanup);
        $this->assertSame(0, $cleanup['incidents']);
        $this->assertCount(1, $this->store->incidents);
        $this->assertArrayHasKey('incidents_total', $middleware->stats());
    }

    public function testSeverityNormalisationAndRanking(): void
    {
        $middleware = $this->middleware();

        $this->assertSame('critical', $middleware->normalizeSeverity('CRITICAL'));
        $this->assertSame('medium', $middleware->normalizeSeverity('nonsense'));
        $this->assertGreaterThan($middleware->severityRank('medium'), $middleware->severityRank('high'));
    }

    public function testIncidentContextIsRedactedBeforeStorage(): void
    {
        $this->middleware()->recordIncident(
            '203.0.113.5',
            'test',
            'desc',
            SecurityMiddleware::SEVERITY_LOW,
            ['password' => 'secret', 'nested' => ['token' => 'abc'], 'note' => 'ok']
        );

        $context = $this->store->incidents[0]['context'];
        $nested = $context['nested'] ?? null;
        $this->assertIsArray($nested);

        $this->assertSame('[REDACTED]', $context['password'] ?? null);
        $this->assertSame('[REDACTED]', $nested['token'] ?? null);
        $this->assertSame('ok', $context['note'] ?? null);
    }

    public function testZeroBlockDurationDoesNotCreateABlock(): void
    {
        $middleware = $this->middleware(['block_duration' => 0]);
        $middleware->blockIp('203.0.113.5', 'should not block');

        $this->assertArrayNotHasKey('203.0.113.5', $this->store->blocks);
    }

    public function testStaticBlockedRangesBlockWithoutStoreEntry(): void
    {
        $middleware = $this->middleware(['blocked_ranges' => ['203.0.113.0/24']]);

        $this->assertTrue($middleware->isIpBlocked('203.0.113.9'));
        $this->assertFalse($middleware->isIpBlocked('198.51.100.5'));
        $this->assertArrayNotHasKey('203.0.113.9', $this->store->blocks);
    }

    public function testInvalidBlockedRangeIsRejectedLoudly(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->middleware(['blocked_ranges' => ['not-a-range']]);
    }

    public function testTrustedIpsRejectsUnspecifiedAddress(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->middleware(['trusted_ips' => ['0.0.0.0']]);
    }

    public function testTrustedIpsRejectsCatchAllRanges(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->middleware(['trusted_ips' => ['0.0.0.0/0']]);
    }

    public function testTrustedIpsRejectsIpv6CatchAllRange(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->middleware(['trusted_ips' => ['::/0']]);
    }

    public function testTrustedIpsRejectsInvalidRange(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->middleware(['trusted_ips' => ['not-a-cidr']]);
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function middleware(array $overrides = []): SecurityMiddleware
    {
        return new SecurityMiddleware($this->store, array_merge([
            'trusted_ips' => [],
            'block_duration' => 3600,
            'max_failed_attempts' => 25,
        ], $overrides));
    }
}
