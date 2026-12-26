<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Middleware;

use Deynekin\PhpShield\Detection\RuleFactory;
use Deynekin\PhpShield\Detection\RuleFeed;
use Deynekin\PhpShield\Detection\RuleInterface;
use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\GeoIp\CountryResolverInterface;
use Deynekin\PhpShield\GeoIp\CsvCountryResolver;
use Deynekin\PhpShield\Ip\CrawlerVerifier;
use Deynekin\PhpShield\Ip\IpResolver;
use Deynekin\PhpShield\Ip\SystemDnsResolver;
use Deynekin\PhpShield\RateLimiting\RateLimiterInterface;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\Support\PathMatcher;
use Deynekin\PhpShield\Support\PayloadRedactor;
use Deynekin\PhpShield\ThreatIntel\IpReputation;
use Deynekin\PhpShield\ThreatIntel\ReputationChecker;

/**
 * Request shield: the single place where an inbound request is inspected before
 * the application handles it.
 *
 *   - Shield (this class) decides: rate limits, payload/header scanning, IP
 *     reputation, and the allow/deny/challenge verdict;
 *   - SecurityMiddleware owns state: blocks, incident journal, counters;
 *   - ReputationChecker adds outside knowledge (AbuseIPDB.com, AbuseIPDB.ru).
 *
 * Honest-visitor contract:
 *   - trusted addresses are never blocked and never counted;
 *   - a hard finding only blocks above block_threshold; anything merely
 *     suspicious is journalled at most once per address per window;
 *   - a reputation outage means "no data", never "deny".
 */
final class Shield
{
    private const GENERIC_FINDING = 'security_policy_violation';

    private const REQUEST_URI_FIELD = '__request_uri';

    private const RAW_BODY_FIELD = '__raw_body';

    private const JSON_BODY_FIELD = '__json_body';

    private const DEFAULT_SCAN_HEADERS = [
        'HTTP_REFERER',
        'HTTP_ORIGIN',
        'HTTP_COOKIE',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
    ];

    private const HEADER_FIELD_LABELS = [
        'HTTP_REFERER' => 'Referer',
        'HTTP_ORIGIN' => 'Origin',
        'HTTP_COOKIE' => 'Cookie',
        'HTTP_X_FORWARDED_FOR' => 'X-Forwarded-For',
        'HTTP_X_REAL_IP' => 'X-Real-IP',
        'CONTENT_TYPE' => 'Content-Type',
        'CONTENT_LENGTH' => 'Content-Length',
    ];

    /**
     * @var list<RuleInterface>
     */
    private readonly array $rules;

    private readonly Config $config;

    private readonly PathMatcher $whitelistedPaths;

    private ?CrawlerVerifier $crawlerVerifier;

    private readonly ?CountryResolverInterface $geoIpResolver;

    /**
     * @var list<string>
     */
    private readonly array $geoIpBlocked;

    /**
     * @var list<string>
     */
    private readonly array $geoIpAllowed;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private readonly SecurityMiddleware $middleware,
        private readonly RateLimiterInterface $rateLimiter,
        private readonly IpResolver $ipResolver,
        array $config = [],
        private readonly ?ReputationChecker $reputation = null,
        ?CrawlerVerifier $crawlerVerifier = null,
        ?CountryResolverInterface $countryResolver = null
    ) {
        $this->config = Config::fromArray($config);
        $rules = RuleFactory::createFromConfig($config);
        $known = [];

        foreach ($rules as $rule) {
            $known[$rule->getName()] = true;
        }

        $feed = RuleFeed::create($config);

        if ($feed instanceof RuleFeed) {
            foreach ($feed->rules() as $rule) {
                if (!isset($known[$rule->getName()])) {
                    $known[$rule->getName()] = true;
                    $rules[] = $rule;
                }
            }
        }

        $this->rules = $rules;
        $this->whitelistedPaths = new PathMatcher($this->config->stringList('whitelisted_paths'));
        $this->crawlerVerifier = $crawlerVerifier;
        $this->geoIpBlocked = self::countryCodes($this->config->raw('geoip.blocked_countries', []), 'geoip.blocked_countries');
        $this->geoIpAllowed = self::countryCodes($this->config->raw('geoip.allowed_countries', []), 'geoip.allowed_countries');
        $this->geoIpResolver = $this->config->nestedBool('geoip.enabled', false)
            ? ($countryResolver ?? new CsvCountryResolver($this->config->nestedString('geoip.database_path', '')))
            : null;
    }

    /**
     * Inspect a request.
     *
     * @param array<string, mixed> $requestData GET/POST payload
     * @param array<string, mixed> $server $_SERVER-like data
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}
     */
    public function inspect(
        array $requestData,
        array $server,
        string $endpoint = 'general',
        ?int $userId = null,
        ?string $rawBody = null
    ): array {
        if (!$this->config->bool('enabled', true)) {
            return self::allow();
        }

        $ip = $this->ipResolver->resolve($server);

        if ($this->middleware->isTrustedIp($ip)) {
            return self::allow();
        }

        if ($this->middleware->isIpBlocked($ip)) {
            return self::deny(403, 'ip_blocked', 'This address is blocked by the request firewall.');
        }

        $mode = $this->config->mode();

        $failedAttempts = $this->escalateFailedAttempts($ip, $mode, $userId, $server);

        if ($failedAttempts !== null) {
            return $failedAttempts;
        }

        $rateDecision = $this->inspectRateLimits($ip, $endpoint, $mode, $userId, $server);

        if ($rateDecision !== null) {
            return $rateDecision;
        }

        $geoDecision = $this->inspectGeoIp($ip, $mode, $userId, $server);

        if ($geoDecision !== null) {
            return $geoDecision;
        }

        $crawlerDecision = $this->inspectCrawler($server, $ip, $mode, $userId);

        if ($crawlerDecision !== null) {
            return $crawlerDecision;
        }

        $reputationDecision = $this->inspectReputation($ip, $mode, $userId, $server);

        if ($reputationDecision !== null) {
            return $reputationDecision;
        }

        $whitelisted = $this->isWhitelistedPath($server);

        if (!$whitelisted && $this->config->bool('enable_content_scanning', true)) {
            $scanData = $this->appendRawBody($this->scanPayload($requestData, $server), $rawBody, $server);
            $threats = $this->scanData($scanData);
            $decision = $this->judgeThreats($threats, $ip, $mode, $userId, $requestData, $server);

            if ($decision !== null) {
                return $decision;
            }
        }

        if (!$whitelisted && $this->config->bool('enable_header_scanning', true)) {
            $headerDecision = $this->inspectHeaders($server, $ip, $mode, $userId);

            if ($headerDecision !== null) {
                return $headerDecision;
            }
        }

        return self::allow();
    }

    /**
     * Boolean facade for call sites that only need the verdict.
     *
     * @param array<string, mixed> $requestData
     * @param array<string, mixed> $server
     */
    public function isRequestAllowed(
        array $requestData,
        array $server,
        string $endpoint = 'general',
        ?int $userId = null,
        ?string $rawBody = null
    ): bool {
        return $this->inspect($requestData, $server, $endpoint, $userId, $rawBody)['blocked'] === false;
    }

    /**
     * Scan request data and return every matched threat.
     *
     * Values are tested as received and after decoding: percent-encoded
     * payloads (%3Cscript%3E), HTML entities and NUL bytes are the normal wire
     * format of an attack even though PHP hands us a decoded array.
     *
     * @param array<string, mixed> $data
     * @return list<array<string, mixed>>
     */
    public function scanData(array $data, string $prefix = ''): array
    {
        $seen = [];

        return $this->scan($data, $prefix, $seen);
    }

    public function middleware(): SecurityMiddleware
    {
        return $this->middleware;
    }

    /**
     * @return list<RuleInterface>
     */
    public function getRules(): array
    {
        return $this->rules;
    }

    public function getConfig(): Config
    {
        return $this->config;
    }

    /**
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}
     */
    private static function allow(): array
    {
        return ['blocked' => false, 'status' => 200, 'reason' => '', 'detail' => '', 'score' => 0, 'findings' => []];
    }

    /**
     * @param list<string> $findings
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}
     */
    private static function deny(int $status, string $reason, string $detail, int $score = 0, array $findings = []): array
    {
        return [
            'blocked' => true,
            'status' => $status,
            'reason' => $reason,
            'detail' => $detail,
            'score' => $score,
            'findings' => $findings,
        ];
    }

    /**
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function escalateFailedAttempts(string $ip, string $mode, ?int $userId, array $server): ?array
    {
        $max = $this->middleware->maxFailedAttempts();

        if ($max === 0 || $this->middleware->failedAttempts($ip) < $max) {
            return null;
        }

        $this->middleware->clearFailedAttempts($ip);

        if ($mode === 'monitor') {
            if ($this->canJournal($ip)) {
                $this->middleware->recordIncident(
                    $ip,
                    'too_many_failures',
                    "Would block after {$max} failed attempts",
                    SecurityMiddleware::SEVERITY_HIGH,
                    $this->incidentContext([], $server, $ip),
                    $userId
                );
            }

            return null;
        }

        $this->middleware->blockIp($ip, "Too many failed attempts ({$max})", SecurityMiddleware::SEVERITY_HIGH);
        $this->middleware->recordIncident(
            $ip,
            'too_many_failures',
            "Blocked after {$max} failed attempts",
            SecurityMiddleware::SEVERITY_HIGH,
            $this->incidentContext([], $server, $ip),
            $userId
        );

        return self::deny(403, 'too_many_failures', 'Too many failed attempts from this address.');
    }

    /**
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function inspectRateLimits(string $ip, string $endpoint, string $mode, ?int $userId, array $server): ?array
    {
        foreach ($this->config->rateLimits() as $name => $limit) {
            if ($this->rateLimiter->allow("rate:{$ip}:{$endpoint}:{$name}", $limit['limit'], $limit['window'])) {
                continue;
            }

            if ($this->canJournal($ip)) {
                $this->middleware->recordIncident(
                    $ip,
                    'rate_limit',
                    "Rate limit '{$name}' exceeded",
                    SecurityMiddleware::SEVERITY_MEDIUM,
                    $this->incidentContext(['endpoint' => $endpoint], $server, $ip),
                    $userId
                );
            }

            if ($mode === 'monitor') {
                continue;
            }

            $this->middleware->blockIp(
                $ip,
                "Rate limit exceeded ({$name})",
                SecurityMiddleware::SEVERITY_MEDIUM,
                $this->config->nonNegativeInt('rate_limit_block_duration', 300)
            );

            return self::deny(429, 'rate_limited', 'Too many requests.');
        }

        return null;
    }

    /**
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function inspectReputation(string $ip, string $mode, ?int $userId, array $server): ?array
    {
        if (!$this->reputation instanceof ReputationChecker || !$this->reputation->isEnabled()) {
            return null;
        }

        $reputation = $this->reputation->lookup($ip);

        if (!$reputation instanceof IpReputation || $reputation->isWhitelisted) {
            return null;
        }

        $blockScore = $this->score('ip_reputation.block_score', 75);
        $flagScore = $this->score('ip_reputation.flag_score', 25);
        $score = $reputation->abuseConfidenceScore;

        if ($score >= $blockScore) {
            $severity = $score >= 90 ? SecurityMiddleware::SEVERITY_CRITICAL : SecurityMiddleware::SEVERITY_HIGH;

            if ($this->canJournal($ip)) {
                $this->middleware->recordIncident(
                    $ip,
                    'ip_reputation',
                    "Abuse confidence score {$score} from {$reputation->provider}",
                    $severity,
                    $this->incidentContext($reputation->toArray(), $server, $ip),
                    $userId
                );
            }

            if ($mode === 'monitor') {
                return null;
            }

            if ($mode === 'challenge') {
                return self::deny(
                    403,
                    'challenge_required',
                    'Additional verification is required.',
                    $score,
                    $this->publicFindings(['ip_reputation:' . $reputation->provider])
                );
            }

            $this->middleware->blockIp($ip, "Bad IP reputation (score {$score}, {$reputation->provider})", $severity);

            return self::deny(
                403,
                'ip_reputation',
                'This address has a bad reputation.',
                $score,
                $this->publicFindings(['ip_reputation:' . $reputation->provider])
            );
        }

        if ($score >= $flagScore && $this->canJournal($ip)) {
            $this->middleware->recordIncident(
                $ip,
                'ip_reputation_flag',
                "Abuse confidence score {$score} from {$reputation->provider}",
                SecurityMiddleware::SEVERITY_LOW,
                $this->incidentContext($reputation->toArray(), $server, $ip),
                $userId
            );
        }

        return null;
    }

    /**
     * @param list<array<string, mixed>> $threats
     * @param array<string, mixed> $requestData
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function judgeThreats(
        array $threats,
        string $ip,
        string $mode,
        ?int $userId,
        array $requestData,
        array $server
    ): ?array {
        if ($threats === []) {
            return null;
        }

        $score = 0;
        $findings = [];

        foreach ($threats as $threat) {
            /** @var mixed $threatScore */
            $threatScore = $threat['score'] ?? null;

            if (is_int($threatScore)) {
                $score += $threatScore;
            }

            if (isset($threat['pattern']) && is_string($threat['pattern'])) {
                $findings[] = $threat['pattern'];
            }
        }

        $findings = array_values(array_unique($findings));
        $severity = match (true) {
            $score >= 80 => SecurityMiddleware::SEVERITY_CRITICAL,
            $score >= 40 => SecurityMiddleware::SEVERITY_HIGH,
            default => SecurityMiddleware::SEVERITY_MEDIUM,
        };

        $blockThreshold = $this->config->nonNegativeInt('block_threshold', 50);
        $challengeThreshold = $this->config->nonNegativeInt('challenge_threshold', 30);
        $context = $this->incidentContext([
            'threats' => $this->sanitizeThreats($threats),
            'payload' => PayloadRedactor::redact($requestData),
            'score' => $score,
        ], $server, $ip);

        if ($score >= $blockThreshold) {
            if ($this->canJournal($ip)) {
                $this->middleware->recordIncident(
                    $ip,
                    'threat_detected',
                    'Threats: ' . implode(', ', $findings),
                    $severity,
                    $context,
                    $userId
                );
            }

            // monitor: the finding is journaled so the operator can tune the
            // thresholds, but the request is never refused.
            if ($mode === 'monitor') {
                return null;
            }

            if ($mode === 'challenge') {
                return self::deny(403, 'challenge_required', 'Additional verification is required.', $score, $this->publicFindings($findings));
            }

            $this->middleware->blockIp($ip, "Threat detected (score: {$score})", $severity);

            return self::deny(403, 'threat_detected', 'The request matches a security rule.', $score, $this->publicFindings($findings));
        }

        if ($mode === 'challenge' && $score >= $challengeThreshold) {
            if ($this->canJournal($ip)) {
                $this->middleware->recordIncident(
                    $ip,
                    'threat_detected',
                    'Threats: ' . implode(', ', $findings),
                    $severity,
                    $context,
                    $userId
                );
            }

            return self::deny(403, 'challenge_required', 'Additional verification is required.', $score, $this->publicFindings($findings));
        }

        // Suspicious but below the threshold: journal once per address per
        // window so a noisy visitor cannot flood the journal.
        if ($score >= $this->config->nonNegativeInt('suspicious_threshold', 20) && $this->canJournal($ip)) {
            $this->middleware->recordIncident(
                $ip,
                'threat_suspicious',
                'Request scored ' . $score . ' (below the block threshold)',
                SecurityMiddleware::SEVERITY_LOW,
                $context,
                $userId
            );
        }

        return null;
    }

    /**
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function inspectHeaders(array $server, string $ip, string $mode, ?int $userId): ?array
    {
        /** @var mixed $rawUserAgent */
        $rawUserAgent = $server['HTTP_USER_AGENT'] ?? '';

        if (is_string($rawUserAgent) && $rawUserAgent !== '') {
            foreach ($this->rules as $rule) {
                if ($rule->getCategory() !== 'headers' || !$rule->isEnabled()) {
                    continue;
                }

                $result = $rule->check($rawUserAgent, 'User-Agent');

                if (!$result['matched']) {
                    continue;
                }

                $description = $result['description'] ?? 'Suspicious User-Agent';

                if ($this->canJournal($ip)) {
                    $this->middleware->recordIncident(
                        $ip,
                        'suspicious_ua',
                        $description,
                        SecurityMiddleware::SEVERITY_MEDIUM,
                        $this->incidentContext(['ua' => mb_substr($rawUserAgent, 0, 120)], $server, $ip),
                        $userId
                    );
                }

                if ($mode === 'monitor') {
                    break;
                }

                if ($mode === 'challenge') {
                    return self::deny(403, 'challenge_required', 'Additional verification is required.', 0, $this->publicFindings(['suspicious_header']));
                }

                $this->middleware->blockIp($ip, 'Suspicious User-Agent', SecurityMiddleware::SEVERITY_MEDIUM);

                return self::deny(403, 'suspicious_user_agent', 'The client signature is not allowed.', 0, $this->publicFindings(['suspicious_header']));
            }
        }

        $extraHeaders = $this->config->stringList('scan_headers', self::DEFAULT_SCAN_HEADERS);
        $scanValues = [];

        foreach ($extraHeaders as $serverKey) {
            if ($serverKey === 'HTTP_USER_AGENT') {
                continue;
            }

            if (!isset($server[$serverKey]) || !is_string($server[$serverKey]) || $server[$serverKey] === '') {
                continue;
            }

            $label = self::HEADER_FIELD_LABELS[$serverKey] ?? $serverKey;
            $scanValues[$label] = mb_substr($server[$serverKey], 0, 8192);
        }

        if ($scanValues === []) {
            return null;
        }

        return $this->judgeThreats($this->scanData($scanValues), $ip, $mode, $userId, $scanValues, $server);
    }

    /**
     * @param array<array-key, mixed> $data
     * @param array<string, true> $seen
     * @return list<array<string, mixed>>
     */
    private function scan(array $data, string $prefix, array &$seen): array
    {
        $threats = [];

        foreach (array_keys($data) as $key) {
            /** @var mixed $value */
            $value = $data[$key] ?? null;
            $fieldName = $prefix !== '' ? $prefix . '.' . (string) $key : (string) $key;

            // Parameters themselves can carry the payload, not only their values.
            foreach ($this->scanValue((string) $key, $fieldName, $seen) as $threat) {
                $threats[] = $threat;
            }

            if (is_array($value)) {
                foreach ($this->scan($value, $fieldName, $seen) as $threat) {
                    $threats[] = $threat;
                }

                continue;
            }

            foreach ($this->scanValue($value, $fieldName, $seen) as $threat) {
                $threats[] = $threat;
            }
        }

        return $threats;
    }

    /**
     * @param array<string, true> $seen
     * @return list<array<string, mixed>>
     */
    private function scanValue(mixed $value, string $fieldName, array &$seen): array
    {
        $threats = [];

        foreach ($this->candidateStrings($value) as $candidate) {
            foreach ($this->rules as $rule) {
                if (!$rule->isEnabled()) {
                    continue;
                }

                // One finding per rule and field: the same payload encoded
                // twice must not inflate the score.
                $dedupeKey = $rule->getName() . '|' . $fieldName;

                if (isset($seen[$dedupeKey])) {
                    continue;
                }

                $result = $rule->check($candidate, $fieldName);

                if ($result['matched']) {
                    $seen[$dedupeKey] = true;
                    $threats[] = $result;
                }
            }
        }

        return $threats;
    }

    /**
     * @return list<string>
     */
    private function candidateStrings(mixed $value): array
    {
        if (is_int($value) || is_float($value)) {
            $value = (string) $value;
        }

        if (!is_string($value) || $value === '') {
            return [];
        }

        $inputLength = strlen($value);
        $budget = $inputLength * 4;
        $usedBytes = $inputLength;
        /** @var list<string> $candidates */
        $candidates = [$value];
        /** @var array<string, true> $seen */
        $seen = [$value => true];
        /** @var list<string> $queue */
        $queue = [$value];
        $head = 0;
        $steps = 0;

        while ($head < count($queue) && $steps < 24) {
            $current = $queue[$head++];
            $steps++;

            $withoutNul = str_replace("\0", '', $current);
            $variants = [
                urldecode($current),
                stripslashes($current),
                html_entity_decode($current, ENT_QUOTES | ENT_HTML5, 'UTF-8'),
            ];

            if ($withoutNul !== $current) {
                $variants[] = $withoutNul;
            }

            foreach ($variants as $variant) {
                if ($variant === '' || $variant === $current || isset($seen[$variant])) {
                    continue;
                }

                $variantBytes = strlen($variant);

                if ($usedBytes + $variantBytes > $budget) {
                    continue;
                }

                $seen[$variant] = true;
                $candidates[] = $variant;
                $queue[] = $variant;
                $usedBytes += $variantBytes;
            }
        }

        return $candidates;
    }

    /**
     * @param array<string, mixed> $requestData
     * @param array<string, mixed> $server
     * @return array<string, mixed>
     */
    private function scanPayload(array $requestData, array $server): array
    {
        if (!$this->config->bool('scan_request_uri', true)) {
            return $requestData;
        }

        if (isset($server['REQUEST_URI']) && is_string($server['REQUEST_URI']) && $server['REQUEST_URI'] !== '') {
            $requestData[self::REQUEST_URI_FIELD] = $server['REQUEST_URI'];
        }

        return $requestData;
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, mixed> $server
     * @return array<string, mixed>
     */
    private function appendRawBody(array $data, ?string $rawBody, array $server): array
    {
        if (!$this->config->bool('scan_raw_body', true)) {
            return $data;
        }

        $maxBytes = max(1, $this->config->nonNegativeInt('max_body_scan_bytes', 65536));
        $body = $rawBody;

        if ($body === null && PHP_SAPI !== 'cli') {
            $body = $this->readRequestBody();
        }

        if (!is_string($body) || $body === '') {
            return $data;
        }

        if (strlen($body) > $maxBytes) {
            $body = substr($body, 0, $maxBytes);
        }

        $data[self::RAW_BODY_FIELD] = $body;

        $trimmed = ltrim($body);

        if ($trimmed !== '' && ($trimmed[0] === '{' || $trimmed[0] === '[')) {
            /** @var mixed $decoded */
            $decoded = json_decode($trimmed, true, 32);

            if (is_array($decoded)) {
                $data[self::JSON_BODY_FIELD] = $decoded;
            }
        }

        return $data;
    }

    private function readRequestBody(): ?string
    {
        $stream = @fopen('php://input', 'rb');

        if (!is_resource($stream)) {
            return null;
        }

        $maxBytes = max(1, $this->config->nonNegativeInt('max_body_scan_bytes', 65536));
        $body = @stream_get_contents($stream, $maxBytes + 1);
        fclose($stream);

        return is_string($body) ? $body : null;
    }

    private function canJournal(string $ip): bool
    {
        $window = max(1, $this->config->nonNegativeInt('incident_throttle_seconds', 600));

        return $this->middleware->recentIncidentCount($ip, $window) === 0;
    }

    /**
     * Keep the resolved address (used as the incident's IP column) together
     * with the raw transport peer, so a forwarded-header mismatch stays visible.
     *
     * @param array<string, mixed> $context
     * @param array<string, mixed> $server
     * @return array<string, mixed>
     */
    private function incidentContext(array $context, array $server, string $ip): array
    {
        /** @var mixed $remoteAddr */
        $remoteAddr = $server['REMOTE_ADDR'] ?? '';

        if (is_int($remoteAddr)) {
            $remoteAddr = (string) $remoteAddr;
        }

        $context['client_ip'] = $ip;
        $context['remote_addr'] = is_string($remoteAddr) ? $remoteAddr : '';

        return $context;
    }

    /**
     * @param list<array<string, mixed>> $threats
     * @return list<array<string, mixed>>
     */
    private function sanitizeThreats(array $threats): array
    {
        $sanitized = [];

        foreach ($threats as $threat) {
            /** @var mixed $field */
            $field = $threat['field'] ?? null;

            if (is_string($field) && PayloadRedactor::isSensitiveKey($field) && isset($threat['snippet'])) {
                $threat['snippet'] = '[REDACTED]';
            }

            $sanitized[] = $threat;
        }

        return $sanitized;
    }

    /**
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function inspectGeoIp(string $ip, string $mode, ?int $userId, array $server): ?array
    {
        if (!$this->geoIpResolver instanceof CountryResolverInterface
            || ($this->geoIpBlocked === [] && $this->geoIpAllowed === [])
        ) {
            return null;
        }

        try {
            $country = $this->geoIpResolver->country($ip);
        } catch (\Throwable $exception) {
            error_log('PHP-Shield GeoIP resolver failed: ' . $exception->getMessage());

            return null;
        }

        if ($country === null) {
            return null;
        }

        $country = strtoupper($country);
        $blocked = in_array($country, $this->geoIpBlocked, true)
            || ($this->geoIpAllowed !== [] && !in_array($country, $this->geoIpAllowed, true));

        if (!$blocked) {
            return null;
        }

        if ($this->canJournal($ip)) {
            $this->middleware->recordIncident(
                $ip,
                'country_blocked',
                "Country {$country} is not allowed",
                SecurityMiddleware::SEVERITY_MEDIUM,
                $this->incidentContext(['country' => $country], $server, $ip),
                $userId
            );
        }

        if ($mode === 'monitor') {
            return null;
        }

        if ($mode === 'challenge') {
            return self::deny(403, 'challenge_required', 'Additional verification is required.', 0, $this->publicFindings(['country_blocked']));
        }

        return self::deny(403, 'country_blocked', 'This country is not allowed.', 0, $this->publicFindings(['country_blocked']));
    }

    /**
     * @return list<string>
     */
    private static function countryCodes(mixed $value, string $key): array
    {
        if ($value === null) {
            return [];
        }

        if (!is_array($value)) {
            throw new ConfigurationException("Configuration key '{$key}' must be an array of ISO country codes.");
        }

        $codes = [];

        foreach ($value as $code) {
            if (!is_string($code) || preg_match('/^[A-Za-z]{2}$/', trim($code)) !== 1) {
                throw new ConfigurationException("Configuration key '{$key}' must contain two-letter ISO country codes.");
            }

            $codes[] = strtoupper(trim($code));
        }

        return array_values(array_unique($codes));
    }

    /**
     * @param array<string, mixed> $server
     * @return array{blocked: bool, status: int, reason: string, detail: string, score: int, findings: list<string>}|null
     */
    private function inspectCrawler(array $server, string $ip, string $mode, ?int $userId): ?array
    {
        if (!$this->config->nestedBool('crawler_verification.enabled', false)) {
            return null;
        }

        $userAgent = $server['HTTP_USER_AGENT'] ?? '';

        if (!is_string($userAgent) || $userAgent === '') {
            return null;
        }

        if (!$this->crawlerVerifier instanceof CrawlerVerifier) {
            $this->crawlerVerifier = new CrawlerVerifier(new SystemDnsResolver());
        }

        if ($this->crawlerVerifier->verify($ip, $userAgent) !== false) {
            return null;
        }

        if ($this->canJournal($ip)) {
            $this->middleware->recordIncident(
                $ip,
                'spoofed_crawler',
                'Crawler User-Agent failed FCrDNS verification',
                SecurityMiddleware::SEVERITY_MEDIUM,
                $this->incidentContext(['ua' => mb_substr($userAgent, 0, 120)], $server, $ip),
                $userId
            );
        }

        if ($mode === 'monitor') {
            return null;
        }

        if ($mode === 'challenge') {
            return self::deny(403, 'challenge_required', 'Additional verification is required.', 0, $this->publicFindings(['spoofed_crawler']));
        }

        $this->middleware->blockIp($ip, 'Spoofed crawler User-Agent', SecurityMiddleware::SEVERITY_MEDIUM);

        return self::deny(403, 'spoofed_crawler', 'The crawler signature could not be verified.', 0, $this->publicFindings(['spoofed_crawler']));
    }

    /**
     * @param array<string, mixed> $server
     */
    private function isWhitelistedPath(array $server): bool
    {
        if ($this->whitelistedPaths->isEmpty()) {
            return false;
        }

        $uri = $server['REQUEST_URI'] ?? null;

        if (!is_string($uri) || $uri === '') {
            return false;
        }

        return $this->whitelistedPaths->matchesRequestUri($uri);
    }

    private function score(string $path, int $default): int
    {
        return max(0, min(100, $this->config->nestedInt($path, $default)));
    }

    /**
     * Rule names are for the incident journal. Callers get a generic reason
     * unless expose_findings is explicitly enabled.
     *
     * @param list<string> $findings
     * @return list<string>
     */
    private function publicFindings(array $findings): array
    {
        if ($findings === [] || $this->config->bool('expose_findings', false)) {
            return $findings;
        }

        return [self::GENERIC_FINDING];
    }
}
