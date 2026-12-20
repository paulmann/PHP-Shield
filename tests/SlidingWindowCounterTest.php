<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\RateLimiting\SlidingWindowCounter;
use PHPUnit\Framework\TestCase;

class SlidingWindowCounterTest extends TestCase
{
    public function testWindowStartIsAlignedToTheWindow(): void
    {
        $this->assertSame(120, SlidingWindowCounter::windowStart(125, 60));
        $this->assertSame(0, SlidingWindowCounter::windowStart(59, 60));
    }

    public function testPreviousBucketIsWeightedAtTheStartOfTheNewWindow(): void
    {
        // A full previous bucket and one hit right after the boundary must not
        // give the caller another full allowance (the old fixed-window bug).
        $this->assertFalse(SlidingWindowCounter::allows(1, 3, 60, 0, 3));
        $this->assertTrue(SlidingWindowCounter::allows(1, 3, 60, 30, 3));
        $this->assertFalse(SlidingWindowCounter::allows(2, 3, 60, 30, 3));
        $this->assertTrue(SlidingWindowCounter::allows(3, 0, 60, 10, 3));
        $this->assertFalse(SlidingWindowCounter::allows(4, 0, 60, 10, 3));
    }

    public function testRemainingAccountsForThePreviousBucket(): void
    {
        $this->assertSame(3, SlidingWindowCounter::remaining(0, 0, 60, 0, 3));
        $this->assertSame(1, SlidingWindowCounter::remaining(2, 0, 60, 10, 3));
        $this->assertSame(0, SlidingWindowCounter::remaining(2, 3, 60, 0, 3));
        $this->assertSame(0, SlidingWindowCounter::remaining(1, 3, 60, 30, 3));
    }
}
