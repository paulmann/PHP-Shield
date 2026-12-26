<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Throwable;

final class DynamicRegexRule extends AbstractRule
{
    public function __construct(
        private readonly string $name,
        private readonly string $pattern,
        private readonly string $category,
        private readonly int $score,
        private readonly string $description
    ) {
        parent::__construct();
    }

    #[\Override]
    public function getName(): string
    {
        return $this->name;
    }

    #[\Override]
    public function getCategory(): string
    {
        return $this->category;
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->match($this->pattern, $value, $fieldName, $this->score, $this->description);
    }

    /**
     * @return array{name: string, pattern: string, category: string, score: int, description: string}
     */
    public function toArray(): array
    {
        return [
            'name' => $this->name,
            'pattern' => $this->pattern,
            'category' => $this->category,
            'score' => $this->score,
            'description' => $this->description,
        ];
    }

    public static function fromArray(mixed $rule): self
    {
        if (!is_array($rule)) {
            throw new ConfigurationException('Rule feed entry must be an object.');
        }

        $name = $rule['name'] ?? null;
        $pattern = $rule['pattern'] ?? null;
        $category = $rule['category'] ?? null;
        $score = $rule['score'] ?? null;
        $description = $rule['description'] ?? null;

        if (!is_string($name) || preg_match('/^[a-z][a-z0-9_]{1,63}$/', $name) !== 1) {
            throw new ConfigurationException('Rule feed entry has an invalid name.');
        }

        if (!is_string($pattern) || strlen($pattern) < 3 || strlen($pattern) > 1000) {
            throw new ConfigurationException('Rule feed entry has an invalid pattern.');
        }

        $delimiter = substr($pattern, 0, 1);
        $closing = match ($delimiter) {
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            default => $delimiter,
        };
        $lastDelimiter = strrpos($pattern, $closing);

        if ($lastDelimiter === false || $lastDelimiter <= 1) {
            throw new ConfigurationException('Rule feed entry has an empty or malformed pattern.');
        }

        if (self::hasNestedQuantifier(substr($pattern, 1, $lastDelimiter - 1))) {
            throw new ConfigurationException('Rule feed entry has a potentially unsafe PCRE pattern.');
        }

        if (!self::isValidPattern($pattern)) {
            throw new ConfigurationException('Rule feed entry has an invalid PCRE pattern.');
        }

        if (!is_string($category) || preg_match('/^[a-z][a-z0-9_-]{1,31}$/', $category) !== 1) {
            throw new ConfigurationException('Rule feed entry has an invalid category.');
        }

        if (!is_int($score) || $score < 1 || $score > 100) {
            throw new ConfigurationException('Rule feed entry has an invalid score.');
        }

        if (!is_string($description) || trim($description) === '' || strlen($description) > 300) {
            throw new ConfigurationException('Rule feed entry has an invalid description.');
        }

        return new self($name, $pattern, $category, $score, trim($description));
    }

    private static function isValidPattern(string $pattern): bool
    {
        if ($pattern === '') {
            return false;
        }

        try {
            return @preg_match($pattern, '') !== false;
        } catch (Throwable) {
            return false;
        }
    }

    private static function hasNestedQuantifier(string $body): bool
    {
        return preg_match('/\([^()]{0,200}[*+][^()]{0,200}\)\s*[*+]/', $body) === 1;
    }
}
