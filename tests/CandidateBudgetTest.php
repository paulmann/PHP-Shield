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

class CandidateBudgetTest extends TestCase
{
    public function testPathologicalMixedEncodingStaysWithinFourTimesInput(): void
    {
        // Before the budget this produced 29 candidates / 27 120 bytes from a
        // 1 800-byte input. The budget is 7 200 bytes.
        $input = str_repeat('\\\\%2525&amp;%00', 120);
        $candidates = $this->candidates($input);
        $usedBytes = array_sum(array_map('strlen', $candidates));

        $this->assertLessThanOrEqual(strlen($input) * 4, $usedBytes);
        $this->assertGreaterThan(strlen($input), $usedBytes);
    }

    public function testTripleEncodedPayloadIsStillDecoded(): void
    {
        $input = '%2525253Cscript%2525253Ealert(1)%2525253C%2525252Fscript%2525253E';
        $candidates = $this->candidates($input);
        $usedBytes = array_sum(array_map('strlen', $candidates));

        $this->assertContains('<script>alert(1)</script>', $candidates);
        $this->assertLessThanOrEqual(strlen($input) * 4, $usedBytes);
    }

    public function testNulOnlyVariantDoesNotCreateAnEndlessBranch(): void
    {
        $input = "safe\0value";
        $candidates = $this->candidates($input);

        $this->assertContains('safevalue', $candidates);
        $this->assertCount(2, $candidates);
    }

    /**
     * @return list<string>
     */
    private function candidates(string $input): array
    {
        $shield = new Shield(
            new SecurityMiddleware(new InMemoryBlockStore()),
            new FakeRateLimiter(),
            new IpResolver()
        );
        $method = new ReflectionMethod(Shield::class, 'candidateStrings');
        /** @var list<string> $candidates */
        $candidates = $method->invoke($shield, $input);

        return $candidates;
    }
}
