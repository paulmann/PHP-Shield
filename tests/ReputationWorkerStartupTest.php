<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use PHPUnit\Framework\TestCase;

class ReputationWorkerStartupTest extends TestCase
{
    public function testWorkerRefusesToStartWithoutExplicitDatabaseVariables(): void
    {
        [$exitCode, $stdout, $stderr] = $this->runWorker([]);

        $this->assertSame(2, $exitCode);
        $this->assertSame('', $stdout);
        $this->assertStringContainsString('Missing required environment variables', $stderr);
        $this->assertStringContainsString('DB_HOST', $stderr);
        $this->assertStringContainsString('DB_USER', $stderr);
        $this->assertStringContainsString('DB_PASS', $stderr);
        $this->assertStringContainsString('DB_NAME', $stderr);
    }

    public function testWorkerRejectsConfigOutsideTheProject(): void
    {
        $outside = (string) tempnam(sys_get_temp_dir(), 'php-shield-outside-');
        file_put_contents($outside, '<?php return [];');

        try {
            [$exitCode, $stdout, $stderr] = $this->runWorker(['PHP_SHIELD_CONFIG' => $outside]);

            $this->assertSame(2, $exitCode);
            $this->assertSame('', $stdout);
            $this->assertStringContainsString('outside the allowed directories', $stderr);
        } finally {
            @unlink($outside);
        }
    }

    /**
     * @param array<string, string> $environment
     * @return array{0: int, 1: string, 2: string}
     */
    private function runWorker(array $environment): array
    {
        if (!function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is not available.');
        }

        $env = [
            'PATH' => (string) getenv('PATH'),
            'SystemRoot' => (string) getenv('SystemRoot'),
        ];

        foreach ($environment as $name => $value) {
            $env[$name] = $value;
        }

        $handle = proc_open(
            [PHP_BINARY, dirname(__DIR__) . '/tools/reputation-worker.php'],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            dirname(__DIR__),
            $env
        );

        $this->assertIsResource($handle);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($handle);

        return [$exitCode, $stdout, $stderr];
    }
}
