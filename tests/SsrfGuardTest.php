<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\SsrfException;
use Deynekin\PhpShield\Ip\SsrfGuard;
use PHPUnit\Framework\TestCase;

class SsrfGuardTest extends TestCase
{
    public function testAllowsPublicAddress(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => $host === 'example.com' ? ['93.184.216.34'] : []);

        $this->assertTrue($guard->isSafeUrl('https://example.com/path'));
        $this->assertTrue(SsrfGuard::isPublicIp('8.8.8.8'));
        $this->assertTrue(SsrfGuard::isPublicIp('93.184.216.34'));
    }

    public function testBlocksLoopbackPrivateAndMetadataTargets(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => $host === 'internal.example' ? ['10.0.0.5'] : []);

        $this->assertFalse($guard->isSafeUrl('http://127.0.0.1/'));
        $this->assertFalse($guard->isSafeUrl('http://169.254.169.254/latest/meta-data/'));
        $this->assertFalse($guard->isSafeUrl('https://metadata.google.internal/'));
        $this->assertFalse($guard->isSafeUrl('https://internal.example/'));
        $this->assertFalse($guard->isSafeUrl('https://[::1]/'));
        $this->assertFalse($guard->isSafeUrl('https://[fd00:ec2::254]/'));
        $this->assertFalse($guard->isSafeUrl('https://example.com:22/'));
        $this->assertFalse($guard->isSafeUrl('https://user:pass@example.com/'));
        $this->assertFalse($guard->isSafeUrl('ftp://example.com/'));
        $this->assertFalse(SsrfGuard::isPublicIp('::ffff:127.0.0.1'));
    }

    public function testBlockedUrlThrows(): void
    {
        $this->expectException(SsrfException::class);

        (new SsrfGuard(static fn (string $host): array => []))->assertSafeUrl('https://example.com/');
    }

    public function testHostResolvingToPrivateAddressIsRejected(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => ['192.168.1.10']);

        $this->assertFalse($guard->isSafeUrl('https://rebind.example/'));
    }

    public function testResolveSafeUrlReturnsCheckedAddressesForPinning(): void
    {
        $guard = new SsrfGuard(static fn (string $host): array => ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']);

        $this->assertSame(
            ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'],
            $guard->resolveSafeUrl('https://example.com/')
        );
    }
}
