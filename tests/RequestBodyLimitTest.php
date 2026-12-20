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
    public function testKnownOversizedContentLengthSkipsReadingTheBody(): void
    {
        $this->assertFalse($this->shouldRead(['CONTENT_LENGTH' => '65537'], 65536));
        $this->assertFalse($this->shouldRead(['HTTP_CONTENT_LENGTH' => '65537'], 65536));
        $this->assertFalse($this->shouldRead(['CONTENT_LENGTH' => '999999999999999999999999'], 65536));
    }

    public function testUnknownOrWithinLimitContentLengthStillReads(): void
    {
        $this->assertTrue($this->shouldRead([], 65536));
        $this->assertTrue($this->shouldRead(['CONTENT_LENGTH' => '65536'], 65536));
        $this->assertTrue($this->shouldRead(['CONTENT_LENGTH' => '0'], 65536));
        $this->assertTrue($this->shouldRead(['CONTENT_LENGTH' => 'not-a-length'], 65536));
    }

    /**
     * @param array<string, mixed> $server
     */
    private function shouldRead(array $server, int $maxBytes): bool
    {
        $shield = new Shield(
            new SecurityMiddleware(new InMemoryBlockStore()),
            new FakeRateLimiter(),
            new IpResolver()
        );
        $method = new ReflectionMethod(Shield::class, 'shouldReadRequestBody');
        /** @var bool $result */
        $result = $method->invoke($shield, $server, $maxBytes);

        return $result;
    }
}
