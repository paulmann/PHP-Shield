<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

use Deynekin\PhpShield\Exception\ConfigurationException;

abstract class AbstractRule implements RuleInterface
{
    protected bool $enabled = true;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(protected readonly array $config = [])
    {
        /** @var mixed $enabled */
        $enabled = $config['enabled'] ?? true;

        if (is_bool($enabled)) {
            $this->enabled = $enabled;

            return;
        }

        if (is_int($enabled)) {
            $this->enabled = $enabled !== 0;

            return;
        }

        if (is_string($enabled)) {
            $parsed = filter_var($enabled, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);

            if ($parsed !== null) {
                $this->enabled = $parsed;

                return;
            }
        }

        throw new ConfigurationException("Configuration key 'enabled' must be a boolean.");
    }

    #[\Override]
    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    /**
     * @return array{matched: bool, pattern?: string, score?: int, description?: string, field?: string, snippet?: string}
     */
    protected function match(
        string $pattern,
        string $value,
        string $fieldName,
        int $score = 10,
        string $description = '',
        ?string $snippetValue = null
    ): array {
        if (!$this->isEnabled()) {
            return ['matched' => false];
        }

        if ($pattern === '') {
            return ['matched' => false];
        }

        $matched = @preg_match($pattern, $value);

        if ($matched === false) {
            error_log('PHP-Shield detection rule ' . $this->getName() . ': invalid PCRE pattern.');

            return ['matched' => false];
        }

        if ($matched === 1) {
            return [
                'matched' => true,
                'pattern' => $this->getName(),
                'score' => $score,
                'description' => $description !== '' ? $description : "Matched pattern in field '{$fieldName}'",
                'field' => $fieldName,
                'snippet' => mb_substr($snippetValue ?? $value, 0, 80),
            ];
        }

        return ['matched' => false];
    }

    /**
     * Return the first matching pattern, preferring the highest score.
     *
     * @param array<string, int> $patterns pattern => score
     * @return array{matched: bool, pattern?: string, score?: int, description?: string, field?: string, snippet?: string}
     */
    protected function matchHighest(array $patterns, string $value, string $fieldName, string $description): array
    {
        arsort($patterns);

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, $description);

            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
