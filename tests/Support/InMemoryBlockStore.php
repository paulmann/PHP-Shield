<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests\Support;

use Deynekin\PhpShield\Storage\AdminLoginStoreInterface;
use Deynekin\PhpShield\Storage\BlockStoreInterface;
use Deynekin\PhpShield\Storage\FailedAttemptStoreInterface;
use Deynekin\PhpShield\Storage\MaintenanceStoreInterface;
use Deynekin\PhpShield\Storage\TotpReplayStoreInterface;

/**
 * In-memory block store so the shield can be tested without MySQL.
 */
final class InMemoryBlockStore implements AdminLoginStoreInterface, BlockStoreInterface, FailedAttemptStoreInterface, MaintenanceStoreInterface, TotpReplayStoreInterface
{
    /**
     * @var array<string, array{type: string, severity: string, reason: string, expiresAt: int|null}>
     */
    public array $blocks = [];

    /**
     * @var list<array{ip: string, userId: int|null, type: string, description: string, severity: string, context: array<array-key, mixed>, occurredAt: int}>
     */
    public array $incidents = [];

    /**
     * @var array<string, int>
     */
    public array $attempts = [];

    /**
     * @var array<string, int>
     */
    public array $attemptTimes = [];

    /**
     * @var array<string, array{failures: int, lastFailureAt: int, lockedUntil: int|null}>
     */
    public array $adminLogins = [];

    /**
     * @var array<string, int>
     */
    public array $totpCounters = [];

    #[\Override]
    public function isBlocked(string $ip): bool
    {
        $block = $this->blocks[$ip] ?? null;

        return $block !== null && ($block['expiresAt'] === null || $block['expiresAt'] > time());
    }

    #[\Override]
    public function isPermanentlyBlocked(string $ip): bool
    {
        $block = $this->blocks[$ip] ?? null;

        return $block !== null
            && $block['type'] === 'permanent'
            && ($block['expiresAt'] === null || $block['expiresAt'] > time());
    }

    #[\Override]
    public function block(
        string $ip,
        string $reason,
        ?int $durationSeconds = null,
        string $type = 'temporary',
        string $severity = 'medium'
    ): void {
        $expiresAt = null;

        if ($type !== 'permanent') {
            $duration = $durationSeconds ?? 3600;

            if ($duration <= 0) {
                $duration = 3600;
            }

            $expiresAt = time() + $duration;
        }

        $this->blocks[$ip] = [
            'type' => $type,
            'severity' => $severity,
            'reason' => $reason,
            'expiresAt' => $expiresAt,
        ];
    }

    #[\Override]
    public function unblock(string $ip): void
    {
        unset($this->blocks[$ip]);
    }

    #[\Override]
    public function getActiveBlocks(int $limit = 100): array
    {
        $rows = [];
        $now = time();

        foreach ($this->blocks as $ip => $block) {
            if ($block['expiresAt'] !== null && $block['expiresAt'] <= $now) {
                continue;
            }

            $rows[] = [
                'ip_address' => $ip,
                'block_type' => $block['type'],
                'severity' => $block['severity'],
                'reason' => $block['reason'],
                'expires_at' => $block['expiresAt'] === null ? null : date('Y-m-d H:i:s', $block['expiresAt']),
                'created_at' => date('Y-m-d H:i:s'),
            ];
        }

        return array_slice($rows, 0, $limit);
    }

    #[\Override]
    public function logIncident(
        string $ip,
        ?int $userId,
        string $type,
        string $description,
        string $severity,
        array $context = []
    ): void {
        $this->incidents[] = [
            'ip' => $ip,
            'userId' => $userId,
            'type' => $type,
            'description' => $description,
            'severity' => $severity,
            'context' => $context,
            'occurredAt' => time(),
        ];
    }

    #[\Override]
    public function countIncidents(string $ip, int $windowSeconds): int
    {
        $count = 0;
        $since = time() - max(1, $windowSeconds);

        foreach ($this->incidents as $incident) {
            if ($incident['ip'] === $ip && $incident['occurredAt'] >= $since) {
                $count++;
            }
        }

        return $count;
    }

    #[\Override]
    public function getRecentIncidents(int $limit = 50): array
    {
        return array_slice(array_reverse($this->incidents), 0, $limit);
    }

    #[\Override]
    public function recordFailedAttempt(string $ip): int
    {
        $this->attempts[$ip] = ($this->attempts[$ip] ?? 0) + 1;
        $this->attemptTimes[$ip] = time();

        return $this->attempts[$ip];
    }

    #[\Override]
    public function getFailedAttempts(string $ip): int
    {
        return $this->attempts[$ip] ?? 0;
    }

    #[\Override]
    public function clearFailedAttempts(string $ip): void
    {
        unset($this->attempts[$ip], $this->attemptTimes[$ip]);
    }

    #[\Override]
    public function recordAdminLoginFailure(string $key, int $windowSeconds): int
    {
        $now = time();
        $windowSeconds = max(1, $windowSeconds);
        $state = $this->adminLogins[$key] ?? null;
        $expiredLock = $state !== null && $state['lockedUntil'] !== null && $state['lockedUntil'] <= $now;
        $staleWindow = $state === null || $state['lastFailureAt'] < $now - $windowSeconds;

        if ($state === null || $expiredLock || $staleWindow) {
            $state = ['failures' => 0, 'lastFailureAt' => $now, 'lockedUntil' => null];
        }

        $state['failures']++;
        $state['lastFailureAt'] = $now;
        $this->adminLogins[$key] = $state;

        return $state['failures'];
    }

    #[\Override]
    public function adminLoginLockoutRemaining(string $key): int
    {
        $lockedUntil = $this->adminLogins[$key]['lockedUntil'] ?? null;

        return is_int($lockedUntil) ? max(0, $lockedUntil - time()) : 0;
    }

    #[\Override]
    public function lockAdminLogin(string $key, int $lockoutSeconds): void
    {
        $state = $this->adminLogins[$key] ?? ['failures' => 0, 'lastFailureAt' => time(), 'lockedUntil' => null];
        $state['lockedUntil'] = time() + max(1, $lockoutSeconds);
        $this->adminLogins[$key] = $state;
    }

    #[\Override]
    public function clearAdminLoginFailures(string $key): void
    {
        unset($this->adminLogins[$key]);
    }

    #[\Override]
    public function claimTotpCounter(string $secret, int $counter): bool
    {
        $lastUsed = $this->totpCounters[$secret] ?? null;

        if ($lastUsed !== null && $counter <= $lastUsed) {
            return false;
        }

        $this->totpCounters[$secret] = $counter;

        return true;
    }

    #[\Override]
    public function lastUsedTotpCounter(string $secret): ?int
    {
        return $this->totpCounters[$secret] ?? null;
    }

    #[\Override]
    public function cleanup(int $retentionDays = 30): array
    {
        $now = time();
        $incidentCutoff = $now - max(1, $retentionDays) * 86400;
        $deleted = [
            'blocks' => 0,
            'incidents' => 0,
            'attempts' => 0,
            'admin_logins' => 0,
        ];

        foreach ($this->blocks as $ip => $block) {
            if ($block['type'] === 'temporary' && $block['expiresAt'] !== null && $block['expiresAt'] <= $now) {
                unset($this->blocks[$ip]);
                $deleted['blocks']++;
            }
        }

        $remainingIncidents = [];

        foreach ($this->incidents as $incident) {
            if ($incident['occurredAt'] < $incidentCutoff) {
                $deleted['incidents']++;
            } else {
                $remainingIncidents[] = $incident;
            }
        }

        $this->incidents = $remainingIncidents;

        foreach ($this->attempts as $ip => $attempts) {
            if (($this->attemptTimes[$ip] ?? 0) < $now - 86400) {
                unset($this->attempts[$ip], $this->attemptTimes[$ip]);
                $deleted['attempts']++;
            }
        }

        foreach ($this->adminLogins as $key => $state) {
            $unlocked = $state['lockedUntil'] === null || $state['lockedUntil'] < $now;

            if ($state['lastFailureAt'] < $now - 86400 && $unlocked) {
                unset($this->adminLogins[$key]);
                $deleted['admin_logins']++;
            }
        }

        return $deleted;
    }

    #[\Override]
    public function getStats(): array
    {
        $now = time();
        $byType = [];
        $topIps = [];
        $activeBlocks = 0;
        $permanentBlocks = 0;
        $incidents24h = 0;
        $highSeverity7d = 0;

        foreach ($this->blocks as $block) {
            if ($block['expiresAt'] !== null && $block['expiresAt'] <= $now) {
                continue;
            }

            $activeBlocks++;

            if ($block['type'] === 'permanent') {
                $permanentBlocks++;
            }
        }

        foreach ($this->incidents as $incident) {
            $byType[$incident['type']] = ($byType[$incident['type']] ?? 0) + 1;
            $topIps[$incident['ip']] = ($topIps[$incident['ip']] ?? 0) + 1;

            if ($incident['occurredAt'] >= $now - 86400) {
                $incidents24h++;
            }

            if (in_array($incident['severity'], ['high', 'critical'], true) && $incident['occurredAt'] >= $now - 7 * 86400) {
                $highSeverity7d++;
            }
        }

        arsort($topIps);

        $top = [];

        foreach (array_slice($topIps, 0, 10, true) as $ip => $hits) {
            $top[] = ['ip' => $ip, 'hits' => $hits];
        }

        return [
            'active_blocks' => $activeBlocks,
            'permanent_blocks' => $permanentBlocks,
            'incidents_24h' => $incidents24h,
            'incidents_total' => count($this->incidents),
            'high_severity_7d' => $highSeverity7d,
            'by_type' => $byType,
            'top_ips' => $top,
        ];
    }
}
