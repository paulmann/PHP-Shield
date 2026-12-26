<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Support\PayloadRedactor;
use PHPUnit\Framework\TestCase;

class PayloadRedactorTest extends TestCase
{
    public function testRedactsSensitiveKeys(): void
    {
        $input = [
            'username' => 'alice',
            'password' => 'secret123',
            'api_token' => 'abc-def',
            'nested' => [
                'credit_card' => '4111111111111111',
                'comment' => 'hello',
            ],
        ];

        $result = PayloadRedactor::redact($input);

        $nested = $result['nested'] ?? null;
        $this->assertIsArray($nested);
        $this->assertSame('alice', $result['username']);
        $this->assertSame('[REDACTED]', $result['password']);
        $this->assertSame('[REDACTED]', $result['api_token']);
        $this->assertSame('[REDACTED]', $nested['credit_card'] ?? null);
        $this->assertSame('hello', $nested['comment'] ?? null);
    }

    public function testTruncatesLongStrings(): void
    {
        $long = str_repeat('a', 300);
        $result = PayloadRedactor::redact(['body' => $long]);
        $body = $result['body'] ?? null;
        $this->assertIsString($body);

        $this->assertStringEndsWith('...[truncated]', $body);
        $this->assertLessThan(250, strlen($body));
    }

    public function testStopsAtMaximumDepth(): void
    {
        $deep = 'leaf';

        for ($i = 0; $i < 20; $i++) {
            $deep = ['level' => $deep];
        }

        $encoded = json_encode(PayloadRedactor::redact(['deep' => $deep]));

        $this->assertIsString($encoded);
        $this->assertStringContainsString('DEPTH_LIMIT_REACHED', $encoded);
    }

    public function testReplacesObjectsInsteadOfLeakingThem(): void
    {
        $result = PayloadRedactor::redact(['object' => new \stdClass()]);

        $this->assertSame('[OBJECT stdClass]', $result['object']);
    }

    public function testPreservesInvalidUtf8WithoutThrowing(): void
    {
        $binary = "\xB1\x31";

        $result = PayloadRedactor::redact(['raw' => $binary]);

        $this->assertSame($binary, $result['raw']);
    }

    public function testKeepsNumericKeysAndValues(): void
    {
        $result = PayloadRedactor::redact(['items' => [0 => 'a', 1 => 'b']]);

        $this->assertSame(['a', 'b'], $result['items']);
    }

    public function testRedactsAdditionalSensitiveKeyShapes(): void
    {
        $result = PayloadRedactor::redact([
            'userPass' => 'a',
            'access_key' => 'b',
            'client_secret' => 'c',
            'otp' => '123456',
            'totp_secret' => 'd',
            'private_key' => 'e',
            'bypass' => 'keep',
            'author' => 'keep',
            'creditCard' => '4111111111111111',
            'cardNumber' => '4111111111111111',
        ]);

        $this->assertSame('[REDACTED]', $result['userPass']);
        $this->assertSame('[REDACTED]', $result['access_key']);
        $this->assertSame('[REDACTED]', $result['client_secret']);
        $this->assertSame('[REDACTED]', $result['otp']);
        $this->assertSame('[REDACTED]', $result['totp_secret']);
        $this->assertSame('[REDACTED]', $result['private_key']);
        $this->assertSame('[REDACTED]', $result['creditCard']);
        $this->assertSame('[REDACTED]', $result['cardNumber']);
        $this->assertSame('keep', $result['bypass']);
        $this->assertSame('keep', $result['author']);
    }

    public function testTruncatesLongStringsThatAlreadyEndWithTheSuffix(): void
    {
        $long = str_repeat('a', 500) . '...[truncated]';
        $result = PayloadRedactor::redact(['body' => $long]);
        $body = $result['body'] ?? null;
        $this->assertIsString($body);

        $this->assertStringEndsWith('...[truncated]', $body);
        $this->assertLessThan(250, strlen($body));
    }

    public function testCapsArrayItems(): void
    {
        $input = [];

        for ($i = 0; $i < 150; $i++) {
            $input['k' . $i] = 'v';
        }

        $result = PayloadRedactor::redact($input);

        $this->assertArrayHasKey('_truncated', $result);
        $this->assertSame('[ITEM_LIMIT_REACHED]', $result['_truncated']);
        $this->assertCount(101, $result);
    }

    public function testTruncationIsIdempotent(): void
    {
        $once = PayloadRedactor::redact(['body' => str_repeat('a', 300)]);
        $twice = PayloadRedactor::redact($once);

        $this->assertSame($once['body'], $twice['body']);
    }

    public function testPublicSensitivityCheck(): void
    {
        $this->assertTrue(PayloadRedactor::isSensitiveKey('admin.password_hash'));
        $this->assertTrue(PayloadRedactor::isSensitiveKey('Cookie'));
        $this->assertTrue(PayloadRedactor::isSensitiveKey('X-Api-Key'));
        $this->assertFalse(PayloadRedactor::isSensitiveKey('comment'));
    }
}
