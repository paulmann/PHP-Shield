<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Support\ConfigPath;
use PHPUnit\Framework\TestCase;

class ConfigPathTest extends TestCase
{
    private string $root = '';

    #[\Override]
    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'php-shield-config-' . bin2hex(random_bytes(6));
        mkdir($this->root . DIRECTORY_SEPARATOR . 'project' . DIRECTORY_SEPARATOR . 'config', 0777, true);
        mkdir($this->root . DIRECTORY_SEPARATOR . 'project-evil' . DIRECTORY_SEPARATOR . 'config', 0777, true);
        mkdir($this->root . DIRECTORY_SEPARATOR . 'operator' . DIRECTORY_SEPARATOR . 'config', 0777, true);
        mkdir($this->root . DIRECTORY_SEPARATOR . 'operator-evil' . DIRECTORY_SEPARATOR . 'config', 0777, true);
        $this->write('project/config/default.php', '<?php return [];');
        $this->write('project/config/production.php', '<?php return [];');
        $this->write('project-evil/config/outside.php', '<?php return [];');
        $this->write('operator/config/extra.php', '<?php return [];');
        $this->write('operator-evil/config/outside.php', '<?php return [];');
    }

    #[\Override]
    protected function tearDown(): void
    {
        $this->remove($this->root);
    }

    public function testDefaultAndInProjectConfigAreAccepted(): void
    {
        $project = $this->root . DIRECTORY_SEPARATOR . 'project';
        $default = $project . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'default.php';

        $this->assertSame(realpath($default), ConfigPath::resolve($project, $default));
        $this->assertSame(
            realpath($project . '/config/production.php'),
            ConfigPath::resolve($project, $default, $project . '/config/production.php')
        );
    }

    public function testConfigOutsideTheProjectIsRejected(): void
    {
        $project = $this->root . DIRECTORY_SEPARATOR . 'project';
        $default = $project . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'default.php';
        $outside = $this->root . DIRECTORY_SEPARATOR . 'project-evil' . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'outside.php';

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('outside the allowed directories');

        ConfigPath::resolve($project, $default, $outside);
    }

    public function testPrefixSharingSiblingIsNotInsideTheOperatorDirectory(): void
    {
        $project = $this->root . DIRECTORY_SEPARATOR . 'project';
        $default = $project . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'default.php';
        $outside = $this->root . DIRECTORY_SEPARATOR . 'operator-evil' . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'outside.php';
        $operator = $this->root . DIRECTORY_SEPARATOR . 'operator';

        $this->expectException(ConfigurationException::class);
        ConfigPath::resolve($project, $default, $outside, $operator);
    }

    public function testOperatorDirectoryAllowsItsOwnConfig(): void
    {
        $project = $this->root . DIRECTORY_SEPARATOR . 'project';
        $default = $project . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'default.php';
        $inside = $this->root . DIRECTORY_SEPARATOR . 'operator' . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'extra.php';
        $operator = $this->root . DIRECTORY_SEPARATOR . 'operator';

        $this->assertSame(realpath($inside), ConfigPath::resolve($project, $default, $inside, $operator));
    }

    public function testMissingConfigIsRejected(): void
    {
        $project = $this->root . DIRECTORY_SEPARATOR . 'project';
        $default = $project . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'default.php';

        $this->expectException(ConfigurationException::class);
        ConfigPath::resolve($project, $default, $project . '/config/missing.php');
    }

    private function write(string $relative, string $contents): void
    {
        file_put_contents($this->root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative), $contents);
    }

    private function remove(string $path): void
    {
        if (!is_dir($path)) {
            return;
        }

        $entries = scandir($path);

        if (!is_array($entries)) {
            return;
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $full = $path . DIRECTORY_SEPARATOR . $entry;
            is_dir($full) ? $this->remove($full) : @unlink($full);
        }

        @rmdir($path);
    }
}
