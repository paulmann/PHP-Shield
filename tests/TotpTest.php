<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Support\Totp;
use PHPUnit\Framework\TestCase;

class TotpTest extends TestCase
{
    private const string RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    public function testRfc6238Vector(): void
    {
        $this->assertSame('287082', Totp::code(self::RFC_SECRET, 59));
        $this->assertTrue(Totp::verify(self::RFC_SECRET, '287082', 1, 59));
    }

    public function testWindowTolerance(): void
    {
        $this->assertTrue(Totp::verify(self::RFC_SECRET, '287082', 1, 89));
        $this->assertFalse(Totp::verify(self::RFC_SECRET, '287082', 1, 119));
    }

    public function testRejectsMalformedCodeAndSecret(): void
    {
        $this->assertFalse(Totp::verify(self::RFC_SECRET, 'abcdef', 1, 59));
        $this->assertFalse(Totp::verify(self::RFC_SECRET, '12345', 1, 59));
        $this->assertFalse(Totp::verify('not-base32!', '287082', 1, 59));
        $this->assertNull(Totp::code('', 59));
    }

    public function testCodeIsSixDigits(): void
    {
        $code = Totp::code(self::RFC_SECRET, 1234567890);

        $this->assertIsString($code);
        $this->assertSame(6, strlen($code));
        $this->assertMatchesRegularExpression('/^\d{6}$/', $code);
    }

    public function testVerifyWithCounterReturnsTheMatchedStep(): void
    {
        $this->assertSame(1, Totp::verifyWithCounter(self::RFC_SECRET, '287082', 1, 59));
        $this->assertNull(Totp::verifyWithCounter(self::RFC_SECRET, '287082', 1, 119));
        $this->assertNull(Totp::verifyWithCounter(self::RFC_SECRET, '000000', 0, 59));
    }

    public function testConfiguredSecretMustBeValidBase32WithEnoughEntropy(): void
    {
        $this->assertTrue(Totp::isValidSecret(self::RFC_SECRET));
        $this->assertTrue(Totp::isValidSecret('gezd gnbv gy3t qojq gezd gnbv gy3t qojq'));
        $this->assertFalse(Totp::isValidSecret('not-base32!'));
        $this->assertFalse(Totp::isValidSecret('ABCDEFGHIJKLMNOP'));
        $this->assertFalse(Totp::isValidSecret(''));
        $this->assertFalse(Totp::isValidSecret('JBSW=Y3DP'));
    }
}
