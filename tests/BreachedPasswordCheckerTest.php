<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\Tests\Support\FakeTransport;
use Deynekin\PhpShield\ThreatIntel\ArrayReputationCache;
use Deynekin\PhpShield\ThreatIntel\BreachedPasswordChecker;
use Deynekin\PhpShield\ThreatIntel\ReputationCacheInterface;
use PHPUnit\Framework\TestCase;
use RuntimeException;

class BreachedPasswordCheckerTest extends TestCase
{
    public function testDetectsBreachedPasswordUsingKAnonymity(): void
    {
        $hash = strtoupper(sha1('password'));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);
        $transport = (new FakeTransport())->respond(200, $suffix . ':123456' . "\r\n" . str_repeat('A', 35) . ':0');
        $checker = new BreachedPasswordChecker($transport, new ArrayReputationCache());

        $this->assertTrue($checker->isBreached('password'));
        $this->assertCount(1, $transport->requests);
        $this->assertStringEndsWith('/range/' . $prefix, $transport->requests[0]['url']);
        $this->assertSame('true', $transport->requests[0]['headers']['Add-Padding'] ?? null);
    }

    public function testReturnsFalseForPasswordNotInRange(): void
    {
        $transport = (new FakeTransport())->respond(200, str_repeat('A', 35) . ':5');
        $checker = new BreachedPasswordChecker($transport);

        $this->assertFalse($checker->isBreached('correct horse battery staple'));
    }

    public function testTransportFailureFailsOpenWithNull(): void
    {
        $transport = (new FakeTransport())->respondWithException(ThreatIntelException::unavailable('hibp', 'down'));
        $checker = new BreachedPasswordChecker($transport);

        $this->assertNull($checker->isBreached('password'));
    }

    public function testRangeResponseIsCached(): void
    {
        $transport = (new FakeTransport())->respond(200, str_repeat('A', 35) . ':5');
        $checker = new BreachedPasswordChecker($transport, new ArrayReputationCache());

        $checker->isBreached('correct horse battery staple');
        $checker->isBreached('correct horse battery staple');
        $this->assertCount(1, $transport->requests);
    }

    public function testCacheFailureFailsOpenWithoutHidingProviderAnswer(): void
    {
        $hash = strtoupper(sha1('password'));
        $transport = (new FakeTransport())->respond(200, substr($hash, 5) . ':42');
        $cache = new class () implements ReputationCacheInterface {
            #[\Override]
            public function get(string $key): mixed
            {
                throw new RuntimeException('cache down');
            }

            #[\Override]
            public function set(string $key, mixed $value, int $ttlSeconds): void
            {
                throw new RuntimeException('cache down');
            }
        };
        $checker = new BreachedPasswordChecker($transport, $cache);

        $this->assertTrue($checker->isBreached('password'));
    }
}
