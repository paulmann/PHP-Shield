<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Ip\IpResolver;
use Deynekin\PhpShield\Middleware\SecurityMiddleware;
use Deynekin\PhpShield\Middleware\Shield;
use Deynekin\PhpShield\Tests\Support\FakeRateLimiter;
use Deynekin\PhpShield\Tests\Support\InMemoryBlockStore;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;

class RequestBodyLimitTest extends TestCase
{
    public function testOversizedExplicitBodyIsTruncatedToTheConfiguredLimit(): void
    {
        $shield = new Shield(
            new SecurityMiddleware(new InMemoryBlockStore()),
            new FakeRateLimiter(),
            new IpResolver(),
            ['max_body_scan_bytes' => 128]
        );
        $method = new ReflectionMethod(Shield::class, 'appendRawBody');
        $result = $method->invoke($shield, ['q' => 'value'], str_repeat('a', 500), []);
        $this->assertIsArray($result);
        $rawBody = $result['__raw_body'] ?? null;
        $this->assertIsString($rawBody);
        $this->assertSame(128, strlen($rawBody));
    }

    public function testDeclaredOversizedContentLengthDoesNotSkipTheBoundedRead(): void
    {
        $shield = new Shield(
            new SecurityMiddleware(new InMemoryBlockStore()),
            new FakeRateLimiter(),
            new IpResolver(),
            ['max_body_scan_bytes' => 128]
        );
        $method = new ReflectionMethod(Shield::class, 'appendRawBody');
        $result = $method->invoke(
            $shield,
            [],
            '{"q":"payload"}',
            ['CONTENT_LENGTH' => '999999999999999999999999']
        );
        $this->assertIsArray($result);
        $this->assertSame('{"q":"payload"}', $result['__raw_body'] ?? null);
    }
}
