<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

use Deynekin\PhpShield\Exception\ConfigurationException;

/**
 * Resolves the PHP_SHIELD_CONFIG override without allowing it to load an
 * arbitrary file. Symlinks are resolved before the containment check.
 */
final class ConfigPath
{
    /**
     * @param string|false|null $configured value of PHP_SHIELD_CONFIG
     * @param string|false|null $allowedDirectory value of PHP_SHIELD_CONFIG_DIR
     */
    public static function resolve(
        string $projectRoot,
        string $defaultFile,
        string|false|null $configured = null,
        string|false|null $allowedDirectory = null
    ): string {
        $root = realpath($projectRoot);

        if ($root === false || !is_dir($root)) {
            throw new ConfigurationException('Project root is not a readable directory.');
        }

        $allowedRoots = [$root];

        if (is_string($allowedDirectory) && trim($allowedDirectory) !== '') {
            $operatorDirectory = realpath(trim($allowedDirectory));

            if ($operatorDirectory === false || !is_dir($operatorDirectory)) {
                throw new ConfigurationException('PHP_SHIELD_CONFIG_DIR is not a readable directory.');
            }

            $allowedRoots[] = $operatorDirectory;
        }

        $candidate = is_string($configured) && trim($configured) !== ''
            ? trim($configured)
            : $defaultFile;
        $real = realpath($candidate);

        if ($real === false || !is_file($real)) {
            throw new ConfigurationException('Configuration file does not exist or is not readable.');
        }

        foreach ($allowedRoots as $allowedRoot) {
            if (self::isInside($real, $allowedRoot)) {
                return $real;
            }
        }

        throw new ConfigurationException('Configuration file is outside the allowed directories.');
    }

    private static function isInside(string $path, string $root): bool
    {
        $normalizedPath = str_replace('\\', '/', $path);
        $normalizedRoot = rtrim(str_replace('\\', '/', $root), '/');

        if ($normalizedRoot === '') {
            return false;
        }

        if (DIRECTORY_SEPARATOR === '\\') {
            $normalizedPath = strtolower($normalizedPath);
            $normalizedRoot = strtolower($normalizedRoot);
        }

        return $normalizedPath === $normalizedRoot
            || str_starts_with($normalizedPath, $normalizedRoot . '/');
    }
}
