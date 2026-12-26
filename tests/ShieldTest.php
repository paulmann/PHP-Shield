<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\GeoIp\CountryResolverInterface;
use Deynekin\PhpShield\Ip\CrawlerVerifier;
use Deynekin\PhpShield\Ip\IpResolver;
use Deynekin\PhpShield\Middleware\SecurityMiddleware;
use Deynekin\PhpShield\Middleware\Shield;
use Deynekin\PhpShield\Tests\Support\FakeDnsResolver;
use Deynekin\PhpShield\Tests\Support\FakeRateLimiter;
use Deynekin\PhpShield\Tests\Support\InMemoryBlockStore;
use Deynekin\PhpShield\ThreatIntel\AbuseIpDbProvider;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationCache;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationQueue;
use Deynekin\PhpShield\ThreatIntel\ReputationChecker;
use Deynekin\PhpShield\ThreatIntel\ReputationWorker;
use PHPUnit\Framework\TestCase;

class ShieldTest extends TestCase
{
    /** @psalm-suppress PropertyNotSetInConstructor */
    private InMemoryBlockStore $store;

    /** @psalm-suppress PropertyNotSetInConstructor */
    private FakeRateLimiter $limiter;

    #[\Override]
    protected function setUp(): void
    {
        $this->store = new InMemoryBlockStore();
        $this->limiter = new FakeRateLimiter();
    }

    public function testAllowsCleanRequest(): void
    {
        $decision = $this->shield()->inspect(
            ['name' => 'Alice', 'comment' => 'Nice article'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertFalse($decision['blocked']);
        $this->assertSame(200, $decision['status']);
        $this->assertSame([], $this->store->incidents);
    }

    public function testFindingsAreGenericByDefaultButDetailedInTheJournal(): void
    {
        $decision = $this->shield(['expose_findings' => false])->inspect(
            ['q' => '<script>alert(1)</script>'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertSame(['security_policy_violation'], $decision['findings']);
        $this->assertStringNotContainsString('xss', implode(',', $decision['findings']));
        $this->assertStringContainsString('xss', $this->store->incidents[0]['description']);
    }

    public function testIncidentContextKeepsResolvedIpAndRawRemoteAddr(): void
    {
        $decision = $this->shield([
            'mode' => 'block',
            'trusted_proxies' => ['10.0.0.0/8'],
            'trusted_ips' => [],
        ])->inspect(
            ['q' => '<script>alert(1)</script>'],
            ['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.44']
        );

        $this->assertTrue($decision['blocked']);
        $incident = $this->store->incidents[0];
        $this->assertSame('203.0.113.44', $incident['ip']);
        $this->assertSame('203.0.113.44', $incident['context']['client_ip']);
        $this->assertSame('10.0.0.5', $incident['context']['remote_addr']);
    }

    public function testRateLimitIncidentAlsoKeepsRawRemoteAddr(): void
    {
        $this->limiter->allow = false;

        $this->shield([
            'mode' => 'monitor',
            'trusted_proxies' => ['10.0.0.0/8'],
            'trusted_ips' => [],
        ])->inspect([], ['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.44']);

        $this->assertSame('10.0.0.5', $this->store->incidents[0]['context']['remote_addr']);
        $this->assertSame('203.0.113.44', $this->store->incidents[0]['context']['client_ip']);
    }

    public function testRejectsPermanentlyBlockedAddress(): void
    {
        $this->store->block('203.0.113.5', 'Known attacker', null, 'permanent', 'critical');

        $decision = $this->shield()->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('ip_blocked', $decision['reason']);
        $this->assertSame(403, $decision['status']);
    }

    public function testRejectsTemporarilyBlockedAddress(): void
    {
        $this->store->block('203.0.113.5', 'Rate limit', 3600);

        $this->assertTrue($this->shield()->inspect([], ['REMOTE_ADDR' => '203.0.113.5'])['blocked']);
    }

    public function testTrustedAddressBypassesEverything(): void
    {
        $shield = $this->shield(['trusted_ips' => ['10.0.0.0/8']]);

        $decision = $shield->inspect(['q' => '<script>alert(1)</script>'], ['REMOTE_ADDR' => '10.1.2.3']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame([], $this->store->incidents);
    }

    public function testMonitorModeLogsButAllows(): void
    {
        $decision = $this->shield(['mode' => 'monitor'])->inspect(
            ['q' => '<script>alert(1)</script>'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertFalse($decision['blocked']);
        $this->assertSame('threat_detected', $this->store->incidents[0]['type']);
        $this->assertSame('critical', $this->store->incidents[0]['severity']);
    }

    public function testBlockModeBlocksHighScoreThreat(): void
    {
        $decision = $this->shield()->inspect(['q' => '<script>alert(1)</script>'], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('threat_detected', $decision['reason']);
        $this->assertContains('xss', $decision['findings']);
        $this->assertTrue($this->store->isBlocked('203.0.113.5'));
        $this->assertSame('critical', $this->store->blocks['203.0.113.5']['severity']);
    }

    public function testChallengeModeRefusesWithoutBlocking(): void
    {
        $decision = $this->shield(['mode' => 'challenge'])->inspect(
            ['q' => "1' UNION SELECT password FROM users --"],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertSame('challenge_required', $decision['reason']);
        $this->assertFalse($this->store->isBlocked('203.0.113.5'));
    }

    public function testRateLimitBreachBlocksWith429(): void
    {
        $this->limiter->allow = false;

        $decision = $this->shield()->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame(429, $decision['status']);
        $this->assertSame('rate_limit', $this->store->incidents[0]['type']);
    }

    public function testRateLimitBreachAllowsInMonitorMode(): void
    {
        $this->limiter->allow = false;

        $decision = $this->shield(['mode' => 'monitor'])->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame('rate_limit', $this->store->incidents[0]['type']);
    }

    public function testScansRequestUri(): void
    {
        $decision = $this->shield()->inspect(
            [],
            ['REMOTE_ADDR' => '203.0.113.5', 'REQUEST_URI' => '/search?q=%3Cscript%3Ealert(1)%3C/script%3E']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertSame('__request_uri', $this->firstThreatField());
    }

    public function testDetectsPercentEncodedPayload(): void
    {
        $decision = $this->shield(['mode' => 'monitor'])->inspect(
            ['q' => '%3Cscript%3Ealert(1)%3C%2Fscript%3E'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertFalse($decision['blocked']);
        $this->assertCount(1, $this->store->incidents);
    }

    public function testDeduplicatesRepeatedMatchesForSameField(): void
    {
        $threats = $this->shield()->scanData(['q' => '<script>alert(1)</script>%3Cscript%3E']);

        $this->assertCount(1, $threats);
    }

    public function testScansNestedArraysAndNamesThePath(): void
    {
        $threats = $this->shield()->scanData(['profile' => ['bio' => '<script>alert(1)</script>']]);

        $this->assertCount(1, $threats);
        $this->assertSame('profile.bio', $threats[0]['field']);
    }

    public function testSuspiciousUserAgentIsBlocked(): void
    {
        $decision = $this->shield()->inspect(
            [],
            ['REMOTE_ADDR' => '203.0.113.5', 'HTTP_USER_AGENT' => 'sqlmap/1.7.2#stable']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertSame('suspicious_ua', $this->store->incidents[0]['type']);
    }

    public function testUnknownModeIsRejectedLoudly(): void
    {
        $shield = $this->shield(['mode' => 'blocks']);

        $this->expectException(ConfigurationException::class);
        $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);
    }

    public function testFailedAttemptsEscalateToBlock(): void
    {
        $this->store->attempts['203.0.113.5'] = 25;

        $decision = $this->shield()->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('too_many_failures', $decision['reason']);
        $this->assertTrue($this->store->isBlocked('203.0.113.5'));
        $this->assertSame(0, $this->store->getFailedAttempts('203.0.113.5'));
    }

    public function testReputationAboveBlockScoreBlocks(): void
    {
        $shield = $this->shield([], $this->reputationChecker($this->reputationResponse(95)));

        $decision = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('ip_reputation', $decision['reason']);
        $this->assertSame('critical', $this->store->blocks['203.0.113.5']['severity']);
        $this->assertSame('ip_reputation', $this->store->incidents[0]['type']);
    }

    public function testReputationInMonitorModeOnlyJournals(): void
    {
        $shield = $this->shield(['mode' => 'monitor'], $this->reputationChecker($this->reputationResponse(95)));

        $decision = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame('ip_reputation', $this->store->incidents[0]['type']);
    }

    public function testReputationBetweenFlagAndBlockOnlyJournals(): void
    {
        $shield = $this->shield([], $this->reputationChecker($this->reputationResponse(40)));

        $decision = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame('ip_reputation_flag', $this->store->incidents[0]['type']);
    }

    public function testLowReputationScoreIsIgnored(): void
    {
        $shield = $this->shield([], $this->reputationChecker($this->reputationResponse(5)));

        $decision = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame([], $this->store->incidents);
    }

    public function testWhitelistedAddressWithHighScoreIsAllowed(): void
    {
        $body = $this->reputationResponse(100, whitelisted: true);
        $shield = $this->shield([], $this->reputationChecker($body));

        $this->assertFalse($shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5'])['blocked']);
    }

    public function testReputationOutageFailsOpen(): void
    {
        $transport = new \Deynekin\PhpShield\Tests\Support\FakeTransport();
        $transport->respondWithException(
            \Deynekin\PhpShield\Exception\ThreatIntelException::unavailable('abuseipdb.com', 'timeout')
        );

        $checker = new ReputationChecker(
            [new AbuseIpDbProvider($transport, 'key')],
            new ArrayReputationCache()
        );

        $this->assertFalse($this->shield([], $checker)->inspect([], ['REMOTE_ADDR' => '203.0.113.5'])['blocked']);
        $this->assertSame([], $this->store->incidents);
    }

    public function testSeverityDrivesBlockDuration(): void
    {
        $middleware = $this->shield()->middleware();

        $this->assertSame(3600, $middleware->durationFor(SecurityMiddleware::SEVERITY_MEDIUM));
        $this->assertSame(43200, $middleware->durationFor(SecurityMiddleware::SEVERITY_CRITICAL));
        $this->assertSame(1800, $middleware->durationFor(SecurityMiddleware::SEVERITY_LOW));
    }

    public function testBooleanFacade(): void
    {
        $shield = $this->shield();

        $this->assertTrue($shield->isRequestAllowed(['q' => 'hello'], ['REMOTE_ADDR' => '203.0.113.5']));
        $this->assertFalse($shield->isRequestAllowed(['q' => '<script>alert(1)</script>'], ['REMOTE_ADDR' => '203.0.113.6']));
    }

    public function testStaticBlockedRangeBlocksWithoutStoreEntry(): void
    {
        $decision = $this->shield(['blocked_ranges' => ['203.0.113.0/24']])
            ->inspect([], ['REMOTE_ADDR' => '203.0.113.9']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('ip_blocked', $decision['reason']);
        $this->assertFalse($this->store->isBlocked('203.0.113.9'));
    }

    public function testWhitelistedPathSkipsPayloadScanning(): void
    {
        $shield = $this->shield(['whitelisted_paths' => ['/health']]);

        $allowed = $shield->inspect(
            ['q' => '<script>alert(1)</script>'],
            ['REMOTE_ADDR' => '203.0.113.5', 'REQUEST_URI' => '/health?full=1']
        );
        $blocked = $shield->inspect(
            ['q' => '<script>alert(1)</script>'],
            ['REMOTE_ADDR' => '203.0.113.6', 'REQUEST_URI' => '/api/health']
        );

        $this->assertFalse($allowed['blocked']);
        $this->assertTrue($blocked['blocked']);
    }

    public function testWhitelistedPathRejectsTraversalAndEncodedUris(): void
    {
        $shield = $this->shield(['whitelisted_paths' => ['/health']]);

        foreach (['/health/../search', '/health/%2e%2e/search', '//evil/health'] as $index => $uri) {
            $decision = $shield->inspect(
                ['q' => '<script>alert(1)</script>'],
                ['REMOTE_ADDR' => '203.0.113.' . (10 + $index), 'REQUEST_URI' => $uri]
            );

            $this->assertTrue($decision['blocked'], $uri);
        }
    }

    public function testGeoIpBlockedCountryIsDeniedAndMonitorOnlyJournals(): void
    {
        $resolver = new class () implements CountryResolverInterface {
            #[\Override]
            public function country(string $ip): string
            {
                return $ip === '203.0.113.5' ? 'RU' : 'US';
            }
        };
        $blocked = $this->shield([
            'geoip' => ['enabled' => true, 'blocked_countries' => ['RU']],
        ], null, null, $resolver)->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($blocked['blocked']);
        $this->assertSame('country_blocked', $blocked['reason']);

        $allowed = $this->shield([
            'geoip' => ['enabled' => true, 'allowed_countries' => ['US']],
        ], null, null, $resolver)->inspect([], ['REMOTE_ADDR' => '203.0.113.6']);

        $this->assertFalse($allowed['blocked']);

        $this->store = new InMemoryBlockStore();
        $monitor = $this->shield([
            'mode' => 'monitor',
            'geoip' => ['enabled' => true, 'blocked_countries' => ['RU']],
        ], null, null, $resolver)->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertFalse($monitor['blocked']);
        $this->assertCount(1, $this->store->incidents);
        $incident = $this->store->incidents[0] ?? null;
        $this->assertIsArray($incident);
        $this->assertSame('country_blocked', $incident['type']);
    }

    public function testSpoofedCrawlerIsBlockedWhenVerificationIsEnabled(): void
    {
        $verifier = new CrawlerVerifier(new FakeDnsResolver());
        $decision = $this->shield(['crawler_verification' => ['enabled' => true]], null, $verifier)
            ->inspect([], ['REMOTE_ADDR' => '66.249.66.1', 'HTTP_USER_AGENT' => 'Googlebot/2.1']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('spoofed_crawler', $decision['reason']);
        $this->assertContains('spoofed_crawler', $decision['findings']);
        $this->assertTrue($this->store->isBlocked('66.249.66.1'));
    }

    public function testVerifiedCrawlerIsAllowed(): void
    {
        $resolver = new FakeDnsResolver(
            ['66.249.66.1' => 'crawl-66-249-66-1.googlebot.com'],
            ['crawl-66-249-66-1.googlebot.com' => ['66.249.66.1']]
        );
        $decision = $this->shield(['crawler_verification' => ['enabled' => true]], null, new CrawlerVerifier($resolver))
            ->inspect([], ['REMOTE_ADDR' => '66.249.66.1', 'HTTP_USER_AGENT' => 'Googlebot/2.1']);

        $this->assertFalse($decision['blocked']);
    }

    public function testSpoofedCrawlerIsJournaledInMonitorMode(): void
    {
        $mode = 'monitor';
        $verifier = new CrawlerVerifier(new FakeDnsResolver());
        $decision = $this->shield([
            'mode' => $mode,
            'crawler_verification' => ['enabled' => true],
        ], null, $verifier)->inspect([], ['REMOTE_ADDR' => '66.249.66.1', 'HTTP_USER_AGENT' => 'Googlebot/2.1']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame('spoofed_crawler', $this->store->incidents[0]['type'] ?? null);
    }

    public function testBlockedCountryIncidentsAreThrottledInBlockMode(): void
    {
        $resolver = new class () implements CountryResolverInterface {
            #[\Override]
            public function country(string $ip): string
            {
                return 'RU';
            }
        };
        $shield = $this->shield([
            'mode' => 'block',
            'geoip' => ['enabled' => true, 'blocked_countries' => ['RU']],
        ], null, null, $resolver);

        $first = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);
        $second = $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($first['blocked']);
        $this->assertTrue($second['blocked']);
        $this->assertSame('country_blocked', $second['reason']);
        $this->assertCount(1, $this->store->incidents);
    }

    public function testSpoofedCrawlerIncidentsAreThrottledInBlockMode(): void
    {
        $verifier = new CrawlerVerifier(new FakeDnsResolver());
        $shield = $this->shield(['crawler_verification' => ['enabled' => true]], null, $verifier);
        $server = ['REMOTE_ADDR' => '66.249.66.1', 'HTTP_USER_AGENT' => 'Googlebot/2.1'];

        $first = $shield->inspect([], $server);
        $second = $shield->inspect([], $server);

        $this->assertTrue($first['blocked']);
        $this->assertTrue($second['blocked']);
        $this->assertSame('spoofed_crawler', $first['reason']);
        $this->assertSame('ip_blocked', $second['reason']);
        $this->assertCount(1, $this->store->incidents);
    }

    public function testChallengeModeReputationDoesNotBlockTheAddress(): void
    {
        $decision = $this->shield(
            ['mode' => 'challenge'],
            $this->reputationChecker($this->reputationResponse(95))
        )->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('challenge_required', $decision['reason']);
        $this->assertFalse($this->store->isBlocked('203.0.113.5'));
        $this->assertSame('ip_reputation', $this->store->incidents[0]['type'] ?? null);
    }

    public function testChallengeModeSuspiciousUserAgentDoesNotBlockTheAddress(): void
    {
        $decision = $this->shield(['mode' => 'challenge'])->inspect(
            [],
            ['REMOTE_ADDR' => '203.0.113.5', 'HTTP_USER_AGENT' => 'sqlmap/1.7.2#stable']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertSame('challenge_required', $decision['reason']);
        $this->assertFalse($this->store->isBlocked('203.0.113.5'));
        $this->assertSame('suspicious_ua', $this->store->incidents[0]['type'] ?? null);
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function shield(
        array $overrides = [],
        ?ReputationChecker $reputation = null,
        ?CrawlerVerifier $crawlerVerifier = null,
        ?CountryResolverInterface $countryResolver = null
    ): Shield {
        $config = $this->config($overrides);

        /** @var mixed $trustedProxies */
        $trustedProxies = $config['trusted_proxies'] ?? [];
        $trustedProxies = is_array($trustedProxies)
            ? array_values(array_filter($trustedProxies, 'is_string'))
            : [];

        return new Shield(
            new SecurityMiddleware($this->store, $config),
            $this->limiter,
            new IpResolver($trustedProxies),
            $config,
            $reputation,
            $crawlerVerifier,
            $countryResolver
        );
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function config(array $overrides = []): array
    {
        return array_merge([
            'enabled' => true,
            'mode' => 'block',
            'enabled_rules' => ['sql_injection', 'xss', 'suspicious_header'],
            'trusted_ips' => [],
            'trusted_proxies' => [],
            'rate_limits' => ['minute' => ['limit' => 60, 'window' => 60]],
            'block_threshold' => 50,
            'challenge_threshold' => 30,
            'suspicious_threshold' => 20,
            'expose_findings' => true,
            'block_duration' => 3600,
            'rate_limit_block_duration' => 300,
            'max_failed_attempts' => 25,
            'scan_request_uri' => true,
            'ip_reputation' => ['block_score' => 75, 'flag_score' => 25],
        ], $overrides);
    }

    public function testAsyncReputationDoesNotTouchTheNetwork(): void
    {
        $transport = new \Deynekin\PhpShield\Tests\Support\FakeTransport();
        $queue = new ArrayReputationQueue();
        $checker = new ReputationChecker(
            [new AbuseIpDbProvider($transport, 'test-key')],
            new ArrayReputationCache(),
            86400,
            5,
            120,
            $queue,
            true
        );

        $decision = $this->shield([], $checker)->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertFalse($decision['blocked']);
        $this->assertSame([], $transport->requests);
        $this->assertSame(1, $queue->size());
        $this->assertSame([], $this->store->incidents);
    }

    public function testAsyncReputationBlocksOnceTheWorkerFilledTheCache(): void
    {
        $transport = (new \Deynekin\PhpShield\Tests\Support\FakeTransport())
            ->respond(200, $this->reputationResponse(95));
        $queue = new ArrayReputationQueue();
        $checker = new ReputationChecker(
            [new AbuseIpDbProvider($transport, 'test-key')],
            new ArrayReputationCache(),
            86400,
            5,
            120,
            $queue,
            true
        );

        $queue->push('203.0.113.5');
        (new ReputationWorker($queue, $checker))->drain();

        $decision = $this->shield([], $checker)->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertTrue($decision['blocked']);
        $this->assertSame('ip_reputation', $decision['reason']);
        $this->assertCount(1, $transport->requests, 'only the worker talks to the API');
    }

    public function testDetectsDoubleEncodedPayload(): void
    {
        $decision = $this->shield()->inspect(
            ['q' => '%253Cscript%253Ealert(1)%253C%252Fscript%253E'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertContains('xss', $decision['findings']);
    }

    public function testDetectsHtmlEntityEncodedPayload(): void
    {
        $decision = $this->shield()->inspect(
            ['q' => '&lt;script&gt;alert(1)&lt;/script&gt;'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertContains('xss', $decision['findings']);
    }

    public function testScansParameterNamesAsWellAsValues(): void
    {
        $decision = $this->shield()->inspect(
            ['<script>alert(1)</script>' => 'value'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertContains('xss', $decision['findings']);
    }

    public function testScansExtraHeadersSuchAsReferer(): void
    {
        $decision = $this->shield()->inspect(
            [],
            [
                'REMOTE_ADDR' => '203.0.113.5',
                'HTTP_REFERER' => 'https://example.test/?q=<script>alert(1)</script>',
            ]
        );

        $this->assertTrue($decision['blocked']);
        $this->assertContains('xss', $decision['findings']);
    }

    public function testScansRawJsonBody(): void
    {
        $decision = $this->shield()->inspect(
            [],
            ['REMOTE_ADDR' => '203.0.113.5'],
            'api',
            null,
            '{"q":"<script>alert(1)</script>"}'
        );

        $this->assertTrue($decision['blocked']);
        $this->assertContains('xss', $decision['findings']);
    }

    public function testScansRawPlainBody(): void
    {
        $decision = $this->shield()->inspect(
            [],
            ['REMOTE_ADDR' => '203.0.113.5'],
            'api',
            null,
            "id=1' UNION SELECT password FROM users--"
        );

        $this->assertTrue($decision['blocked']);
        $this->assertContains('sql_injection', $decision['findings']);
    }

    public function testChallengeModeUsesChallengeThreshold(): void
    {
        $decision = $this->shield(['mode' => 'challenge'])->inspect(
            ['q' => "1' OR 1=1"],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $this->assertTrue($decision['blocked']);
        $this->assertSame('challenge_required', $decision['reason']);
        $this->assertSame(30, $decision['score']);
        $this->assertFalse($this->store->isBlocked('203.0.113.5'));
    }

    public function testMonitorModeThrottlesRepeatedIncidents(): void
    {
        $shield = $this->shield(['mode' => 'monitor']);

        $shield->inspect(['q' => '<script>alert(1)</script>'], ['REMOTE_ADDR' => '203.0.113.5']);
        $shield->inspect(['q' => '<script>alert(1)</script>'], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertCount(1, $this->store->incidents);
    }

    public function testMonitorModeThrottlesRateLimitIncidents(): void
    {
        $this->limiter->allow = false;
        $shield = $this->shield(['mode' => 'monitor']);

        $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);
        $shield->inspect([], ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertCount(1, $this->store->incidents);
    }

    public function testSensitiveFieldSnippetIsRedactedInIncidentContext(): void
    {
        $this->shield(['mode' => 'monitor'])->inspect(
            ['cookie' => '<script>alert(1)</script>'],
            ['REMOTE_ADDR' => '203.0.113.5']
        );

        $context = $this->store->incidents[0]['context'];
        $threats = $context['threats'] ?? null;
        $this->assertIsArray($threats);
        $first = $threats[0] ?? null;
        $this->assertIsArray($first);

        $this->assertSame('[REDACTED]', $first['snippet'] ?? null);
    }

    private function reputationChecker(string $body): ReputationChecker
    {
        $transport = new \Deynekin\PhpShield\Tests\Support\FakeTransport();
        $transport->respond(200, $body);

        return new ReputationChecker([new AbuseIpDbProvider($transport, 'test-key')], new ArrayReputationCache());
    }

    private function reputationResponse(int $score, bool $whitelisted = false): string
    {
        return (string) json_encode([
            'data' => [
                'ipAddress' => '203.0.113.5',
                'isPublic' => true,
                'isWhitelisted' => $whitelisted,
                'abuseConfidenceScore' => $score,
                'countryCode' => 'RU',
                'usageType' => 'Data Center/Web Hosting/Transit',
                'isp' => 'Example ISP',
                'totalReports' => 12,
                'numDistinctUsers' => 4,
                'lastReportedAt' => '2026-11-06T18:39:06+00:00',
            ],
        ]);
    }

    private function firstThreatField(): string
    {
        $context = $this->store->incidents[0]['context'] ?? [];
        /** @var mixed $threatsRaw */
        $threatsRaw = $context['threats'] ?? null;
        $threats = is_array($threatsRaw) ? $threatsRaw : [];
        /** @var mixed $first */
        $first = $threats[0] ?? null;

        if (!is_array($first)) {
            return '';
        }

        /** @var mixed $field */
        $field = $first['field'] ?? null;

        return is_string($field) ? $field : '';
    }
}
