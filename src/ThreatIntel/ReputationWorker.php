<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

use Deynekin\PhpShield\Exception\ThreatIntelException;
use Throwable;

/**
 * Drains the reputation queue outside the request path.
 *
 * Run it from cron every minute:
 *
 *   * * * * * php /path/to/PHP-Shield/tools/reputation-worker.php
 *
 * The worker respects the provider quota: `perRun` limits the number of
 * lookups per run, and whatever is left stays queued for the next run. A
 * failed lookup is retried later with backoff, so one broken provider cannot
 * spin the queue.
 */
final class ReputationWorker
{
    public function __construct(
        private readonly ReputationQueueInterface $queue,
        private readonly ReputationChecker $checker,
        private readonly int $batchSize = 50,
        private readonly int $perRun = 100,
        private readonly int $retryAfterSeconds = 300
    ) {
    }

    /**
     * @return array{processed: int, fetched: int, empty: int, failed: int, skipped: int, queued: int}
     */
    public function drain(): array
    {
        $stats = ['processed' => 0, 'fetched' => 0, 'empty' => 0, 'failed' => 0, 'skipped' => 0, 'queued' => 0];

        if (!$this->checker->isEnabled()) {
            return $stats;
        }

        $budget = $this->perRun > 0 ? $this->perRun : PHP_INT_MAX;
        $batches = 0;

        do {
            $batch = $this->queue->claim(max(1, $this->batchSize));

            if ($batch === []) {
                break;
            }

            $budgetReached = false;

            foreach ($batch as $ip) {
                $used = $stats['fetched'] + $stats['empty'] + $stats['failed'];

                if ($used >= $budget) {
                    // The queue keeps the address; the next run continues here.
                    $stats['skipped']++;
                    $budgetReached = true;

                    continue;
                }

                $stats['processed']++;

                try {
                    $reputation = $this->checker->fetchOrThrow($ip);
                } catch (ThreatIntelException $exception) {
                    $stats['failed']++;
                    $retryAfter = $exception->getRetryAfter() > 0
                        ? $exception->getRetryAfter()
                        : $this->retryAfterSeconds;
                    $this->queue->fail($ip, $exception->getMessage(), $retryAfter);

                    continue;
                } catch (Throwable $exception) {
                    error_log('PHP-Shield ReputationWorker: ' . $exception->getMessage());
                    $stats['failed']++;
                    $this->queue->fail($ip, $exception->getMessage(), $this->retryAfterSeconds);

                    continue;
                }

                if ($reputation instanceof IpReputation) {
                    $stats['fetched']++;
                } else {
                    $stats['empty']++;
                }

                $this->queue->complete($ip);
            }

            $batches++;

            if ($budgetReached || $batches >= 1000) {
                break;
            }
        } while ($stats['fetched'] + $stats['empty'] + $stats['failed'] < $budget);

        $stats['queued'] = $this->queue->size();

        return $stats;
    }
}
