<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\SsrfException;
use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\Ip\SsrfGuard;
use Deynekin\PhpShield\ThreatIntel\CurlTransport;
use PHPUnit\Framework\TestCase;

class CurlTransportTest extends TestCase
{
    public function testRejectsHeaderNameInjectionBeforeSendingRequest(): void
    {
        $transport = new CurlTransport('test', new SsrfGuard(static fn (string $host): array => ['93.184.216.34']));

        $this->expectException(ThreatIntelException::class);

        $transport->get('https://example.com/', ['Bad Header' => 'value'], 1.0);
    }

    public function testRejectsHeaderValueCrlfInjectionBeforeSendingRequest(): void
    {
        $transport = new CurlTransport('test', new SsrfGuard(static fn (string $host): array => ['93.184.216.34']));

        $this->expectException(ThreatIntelException::class);

        $transport->get('https://example.com/', ['X-Test' => "value\r\nInjected: 1"], 1.0);
    }

    public function testRejectsPrivateDestinationBeforeSendingRequest(): void
    {
        $transport = new CurlTransport('test', new SsrfGuard(static fn (string $host): array => ['127.0.0.1']));

        try {
            $transport->get('https://internal.example/', [], 1.0);
            $this->fail('Expected SsrfException');
        } catch (SsrfException) {
            $this->addToAssertionCount(1);
        }
    }
}
