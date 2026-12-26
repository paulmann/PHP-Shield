<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

/**
 * In-process queue: fine for tests, single-run tools and CLI workers, but it
 * does not survive the request that filled it — use MysqlReputationQueue when
 * the enqueue and the worker live in different processes.
 */
final class ArrayReputationQueue implements ReputationQueueInterface
{
    /**
     * @var array<string, array{attempts: int, dueAt: int, lastError: string}>
     */
    private array $entries = [];

    public function __construct(private readonly int $maxSize = 0)
    {
    }

    #[\Override]
    public function push(string $ip): void
    {
        if ($ip === '' || isset($this->entries[$ip])) {
            return;
        }

        if ($this->maxSize > 0 && count($this->entries) >= $this->maxSize) {
            return;
        }

        $this->entries[$ip] = ['attempts' => 0, 'dueAt' => time(), 'lastError' => ''];
    }

    #[\Override]
    public function claim(int $limit): array
    {
        $due = [];
        $now = time();

        foreach ($this->entries as $ip => $entry) {
            if ($entry['dueAt'] <= $now) {
                $due[$ip] = $entry['dueAt'];
            }
        }

        asort($due);

        return array_slice(array_keys($due), 0, max(1, $limit));
    }

    #[\Override]
    public function complete(string $ip): void
    {
        unset($this->entries[$ip]);
    }

    #[\Override]
    public function fail(string $ip, string $error, int $retryAfterSeconds = 300): void
    {
        if (!isset($this->entries[$ip])) {
            return;
        }

        $this->entries[$ip] = [
            'attempts' => $this->entries[$ip]['attempts'] + 1,
            'dueAt' => time() + max(1, $retryAfterSeconds),
            'lastError' => mb_substr($error, 0, 255),
        ];
    }

    #[\Override]
    public function size(): int
    {
        return count($this->entries);
    }
}
