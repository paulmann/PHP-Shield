<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Ip\CrawlerVerifier;
use Deynekin\PhpShield\Tests\Support\FakeDnsResolver;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationCache;
use PHPUnit\Framework\TestCase;

class CrawlerVerifierTest extends TestCase
{
    public function testVerifiedGooglebotPassesForwardConfirmedReverseDns(): void
    {
        $ip = '66.249.66.1';
        $resolver = new FakeDnsResolver(
            [$ip => 'crawl-66-249-66-1.googlebot.com'],
            ['crawl-66-249-66-1.googlebot.com' => [$ip]]
        );
        $verifier = new CrawlerVerifier($resolver);

        $this->assertSame('googlebot', $verifier->identify('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)')['name'] ?? null);
        $this->assertTrue($verifier->verify($ip, 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'));
        $this->assertTrue($verifier->isVerified($ip, 'Googlebot/2.1'));
    }

    public function testSpoofedGooglebotFailsForwardConfirmation(): void
    {
        $ip = '66.249.66.1';
        $resolver = new FakeDnsResolver(
            [$ip => 'crawl-1.googlebot.com'],
            ['crawl-1.googlebot.com' => ['66.249.66.2']]
        );
        $verifier = new CrawlerVerifier($resolver);

        $this->assertFalse($verifier->verify($ip, 'Googlebot/2.1'));
    }

    public function testSuffixMatchIsDotBoundaryAware(): void
    {
        $ip = '66.249.66.1';
        $resolver = new FakeDnsResolver(
            [$ip => 'crawl.notgooglebot.com'],
            ['crawl.notgooglebot.com' => [$ip]]
        );
        $verifier = new CrawlerVerifier($resolver);

        $this->assertFalse($verifier->verify($ip, 'Googlebot/2.1'));
    }

    public function testNonCrawlerUserAgentReturnsNull(): void
    {
        $verifier = new CrawlerVerifier(new FakeDnsResolver());

        $this->assertNull($verifier->identify('Mozilla/5.0 Firefox/120.0'));
        $this->assertNull($verifier->verify('66.249.66.1', 'Mozilla/5.0 Firefox/120.0'));
    }

    public function testPrivateAddressIsNeverVerifiedAsCrawler(): void
    {
        $resolver = new FakeDnsResolver(
            ['10.0.0.5' => 'crawl-1.googlebot.com'],
            ['crawl-1.googlebot.com' => ['10.0.0.5']]
        );
        $verifier = new CrawlerVerifier($resolver);

        $this->assertFalse($verifier->verify('10.0.0.5', 'Googlebot/2.1'));
    }

    public function testVerificationIsCached(): void
    {
        $ip = '66.249.66.1';
        $resolver = new FakeDnsResolver(
            [$ip => 'crawl-66-249-66-1.googlebot.com'],
            ['crawl-66-249-66-1.googlebot.com' => [$ip]]
        );
        $verifier = new CrawlerVerifier($resolver, new ArrayReputationCache(), 3600);

        $this->assertTrue($verifier->verify($ip, 'Googlebot/2.1'));
        $this->assertTrue($verifier->verify($ip, 'Googlebot/2.1'));
        $this->assertSame(1, $resolver->reverseCalls);
        $this->assertSame(1, $resolver->forwardCalls);
    }

    public function testTelegramBotLikeTwitterBotIsIdentifiedAsTelegram(): void
    {
        $verifier = new CrawlerVerifier(new FakeDnsResolver());

        $identity = $verifier->identify('TelegramBot (like TwitterBot)');

        $this->assertSame('telegrambot', $identity['name'] ?? null);
    }

    public function testGoogleusercontentDomainDoesNotConfirmGooglebot(): void
    {
        $ip = '66.249.66.1';
        $resolver = new FakeDnsResolver(
            [$ip => 'crawl-1.googleusercontent.com'],
            ['crawl-1.googleusercontent.com' => [$ip]]
        );
        $verifier = new CrawlerVerifier($resolver);

        $this->assertFalse($verifier->verify($ip, 'Googlebot/2.1'));
    }
}
