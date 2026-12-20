<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Ip\IpRangeList;
use PHPUnit\Framework\TestCase;

class IpRangeListTest extends TestCase
{
    public function testMatchesCidrExactAndWildcardRanges(): void
    {
        $list = new IpRangeList(['203.0.113.0/24', '198.51.100.7', '192.0.2.*', '192.0.3.[10-20]']);

        $this->assertTrue($list->contains('203.0.113.99'));
        $this->assertTrue($list->contains('198.51.100.7'));
        $this->assertTrue($list->contains('192.0.2.44'));
        $this->assertTrue($list->contains('192.0.3.15'));
        $this->assertFalse($list->contains('192.0.3.21'));
        $this->assertFalse($list->contains('198.51.100.8'));
        $this->assertFalse($list->contains('not-an-ip'));
    }

    public function testMatchesLinearAndIpv6Ranges(): void
    {
        $list = new IpRangeList(['203.0.113.10-203.0.113.20', '2001:db8:abcd::/48', '2001:db8:1::1-2001:db8:1::ff']);

        $this->assertTrue($list->contains('203.0.113.10'));
        $this->assertTrue($list->contains('203.0.113.20'));
        $this->assertFalse($list->contains('203.0.113.21'));
        $this->assertTrue($list->contains('2001:db8:abcd::1234'));
        $this->assertTrue($list->contains('2001:db8:1::80'));
        $this->assertFalse($list->contains('2001:db8:2::1'));
    }

    public function testIpv4MappedIpv6IsCanonicalised(): void
    {
        $list = new IpRangeList(['203.0.113.0/24']);

        $this->assertTrue($list->contains('::ffff:203.0.113.5'));
    }

    public function testNonCanonicalIpv6ExactRangeIsMatched(): void
    {
        $list = new IpRangeList(['2001:0db8:0:0:0:0:0:1']);

        $this->assertTrue($list->contains('2001:db8::1'));
        $this->assertTrue($list->contains('2001:0db8:0:0:0:0:0:1'));
        $this->assertFalse($list->contains('2001:db8::2'));
    }

    public function testRejectsInvalidRange(): void
    {
        $this->expectException(ConfigurationException::class);

        new IpRangeList(['192.0.2.300']);
    }

    public function testRejectsReversedLinearRange(): void
    {
        $this->expectException(ConfigurationException::class);

        new IpRangeList(['203.0.113.200-203.0.113.10']);
    }
}
