<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests\Support;

use Deynekin\PhpShield\Admin\SessionInterface;

/**
 * In-memory session for tests.
 */
final class FakeSession implements SessionInterface
{
    /**
     * @var array<string, mixed>
     */
    private array $values = [];

    #[\Override]
    public function start(): void
    {
    }

    #[\Override]
    public function get(string $key, mixed $default = null): mixed
    {
        return $this->values[$key] ?? $default;
    }

    #[\Override]
    public function set(string $key, mixed $value): void
    {
        $this->values[$key] = $value;
    }

    #[\Override]
    public function remove(string $key): void
    {
        unset($this->values[$key]);
    }

    #[\Override]
    public function regenerate(bool $deleteOld = true): void
    {
    }

    #[\Override]
    public function destroy(): void
    {
        $this->values = [];
    }

    /**
     * @return array<string, mixed>
     */
    #[\Override]
    public function all(): array
    {
        return $this->values;
    }
}
