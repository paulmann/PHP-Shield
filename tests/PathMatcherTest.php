<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Support\PathMatcher;
use PHPUnit\Framework\TestCase;

class PathMatcherTest extends TestCase
{
    public function testExactAndWildcardPatterns(): void
    {
        $matcher = new PathMatcher(['/health', '/api/public/*']);

        $this->assertTrue($matcher->matches('/health'));
        $this->assertFalse($matcher->matches('/health/deep'));
        $this->assertTrue($matcher->matches('/api/public/items'));
        $this->assertFalse($matcher->matches('/api/private/items'));
        $this->assertTrue($matcher->isEmpty() === false);
    }

    public function testExtractPathStripsQueryAndFragment(): void
    {
        $this->assertSame('/api/public/items', PathMatcher::extractPath('/api/public/items?x=1#frag'));
        $this->assertSame('/', PathMatcher::extractPath(''));
    }

    public function testEmptyMatcherNeverMatches(): void
    {
        $matcher = new PathMatcher();

        $this->assertTrue($matcher->isEmpty());
        $this->assertFalse($matcher->matches('/anything'));
    }

    public function testRejectsNonCanonicalPathsAndEncodedUris(): void
    {
        $matcher = new PathMatcher(['/health', '/api/public/*']);

        $this->assertFalse($matcher->matches('/api/public/../admin'));
        $this->assertFalse($matcher->matches('/api/public//admin'));
        $this->assertFalse($matcher->matches('/api/public/%2e%2e/admin'));
        $this->assertFalse($matcher->matchesRequestUri('//evil/api/public/admin'));
        $this->assertFalse($matcher->matchesRequestUri('/api/public/%2e%2e/admin'));
        $this->assertFalse($matcher->matchesRequestUri('/api/public/../admin'));
        $this->assertFalse($matcher->matchesRequestUri('https://example.com/api/public/items'));
        $this->assertTrue($matcher->matchesRequestUri('/api/public/items?x=%20'));
    }
}
