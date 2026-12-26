<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

use Deynekin\PhpShield\Exception\ConfigurationException;
use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\Support\Config;
use Deynekin\PhpShield\ThreatIntel\CurlTransport;
use Deynekin\PhpShield\ThreatIntel\HttpTransportInterface;
use Throwable;

/**
 * Signed external detection-rule feed. The request path only verifies and
 * reads the cached envelope; network updates run from tools/rules-feed.php.
 */
final class RuleFeed
{
    private const MAX_CACHE_ENTRIES = 8;

    /**
     * @var array<string, list<DynamicRegexRule>>
     */
    private static array $ruleCache = [];

    public function __construct(
        private readonly string $feedUrl,
        private readonly string $cacheFile,
        private readonly string $publicKeyBase64,
        private readonly int $maxRules = 200,
        private readonly float $timeout = 2.0,
        private readonly ?HttpTransportInterface $transport = null
    ) {
        $key = base64_decode($publicKeyBase64, true);

        if ($feedUrl === '' || $cacheFile === '' || $key === false || strlen($key) !== 32) {
            throw new ConfigurationException(
                'Configuration keys rule_feed.url, rule_feed.cache_file and rule_feed.public_key must be set to valid values.'
            );
        }

        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw new ConfigurationException('The sodium extension is required when rule_feed.enabled is true.');
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    public static function create(array $config, ?HttpTransportInterface $transport = null): ?self
    {
        $cfg = Config::fromArray($config);

        if (!$cfg->nestedBool('rule_feed.enabled', false)) {
            return null;
        }

        return new self(
            $cfg->nestedString('rule_feed.url', ''),
            $cfg->nestedString('rule_feed.cache_file', ''),
            $cfg->nestedString('rule_feed.public_key', ''),
            max(1, min(1000, $cfg->nestedInt('rule_feed.max_rules', 200))),
            max(0.1, $cfg->nestedFloat('rule_feed.timeout', 2.0)),
            $transport ?? new CurlTransport()
        );
    }

    public function update(): int
    {
        if (!$this->transport instanceof HttpTransportInterface) {
            throw ThreatIntelException::unavailable('rule feed', 'no HTTP transport configured');
        }

        $response = $this->transport->get($this->feedUrl, ['Accept' => 'application/json'], $this->timeout);

        if ($response['status'] !== 200) {
            throw ThreatIntelException::unavailable('rule feed', 'HTTP ' . $response['status']);
        }

        $rules = $this->parseEnvelope($response['body']);
        $directory = dirname($this->cacheFile);

        if (!is_dir($directory) && !@mkdir($directory, 0775, true) && !is_dir($directory)) {
            throw new ConfigurationException('Rule feed cache directory is not writable: ' . $directory);
        }

        $temporary = @tempnam($directory, 'php-shield-rules-');

        if ($temporary === false) {
            throw new ConfigurationException('Rule feed cache file could not be created.');
        }

        $written = @file_put_contents($temporary, $response['body'], LOCK_EX);

        if ($written === false || $written !== strlen($response['body']) || !@rename($temporary, $this->cacheFile)) {
            @unlink($temporary);
            throw new ConfigurationException('Rule feed cache file could not be written.');
        }

        @chmod($this->cacheFile, 0640);
        self::$ruleCache = [];

        return count($rules);
    }

    /**
     * @return list<DynamicRegexRule>
     */
    public function rules(): array
    {
        if (!is_file($this->cacheFile) || !is_readable($this->cacheFile)) {
            return [];
        }

        $stat = @stat($this->cacheFile);
        $resolved = realpath($this->cacheFile);
        $cacheKey = ($resolved !== false ? $resolved : $this->cacheFile)
            . ':' . (is_array($stat) ? $stat['mtime'] . ':' . $stat['size'] : '');

        if (isset(self::$ruleCache[$cacheKey])) {
            return self::$ruleCache[$cacheKey];
        }

        $raw = @file_get_contents($this->cacheFile);

        if (!is_string($raw) || $raw === '') {
            return [];
        }

        try {
            $rules = $this->parseEnvelope($raw);
        } catch (Throwable $exception) {
            error_log('PHP-Shield RuleFeed: ' . $exception->getMessage());

            return [];
        }

        self::$ruleCache[$cacheKey] = $rules;

        if (count(self::$ruleCache) > self::MAX_CACHE_ENTRIES) {
            self::$ruleCache = array_slice(self::$ruleCache, -self::MAX_CACHE_ENTRIES, null, true);
        }

        return $rules;
    }

    /**
     * @return list<DynamicRegexRule>
     */
    private function parseEnvelope(string $raw): array
    {
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw ThreatIntelException::unavailable('rule feed', 'the sodium extension is required');
        }

        /** @var mixed $envelope */
        $envelope = json_decode($raw, true, 8);

        if (!is_array($envelope)) {
            throw ThreatIntelException::unavailable('rule feed', 'invalid envelope');
        }

        /** @var mixed $encodedPayload */
        $encodedPayload = $envelope['payload'] ?? null;
        /** @var mixed $encodedSignature */
        $encodedSignature = $envelope['signature'] ?? null;

        if (!is_string($encodedPayload) || !is_string($encodedSignature)) {
            throw ThreatIntelException::unavailable('rule feed', 'invalid envelope');
        }

        $payload = self::base64UrlDecode($encodedPayload);
        $signature = self::base64UrlDecode($encodedSignature);
        $key = base64_decode($this->publicKeyBase64, true);

        if ($payload === null || $signature === null || $signature === '' || $key === false || strlen($key) !== 32) {
            throw ThreatIntelException::unavailable('rule feed', 'invalid payload or signature encoding');
        }

        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
            throw ThreatIntelException::unavailable('rule feed', 'invalid signature length');
        }

        if (!sodium_crypto_sign_verify_detached($signature, $payload, $key)) {
            throw ThreatIntelException::unavailable('rule feed', 'signature verification failed');
        }

        /** @var mixed $document */
        $document = json_decode($payload, true, 16);

        if (!is_array($document)) {
            throw ThreatIntelException::unavailable('rule feed', 'payload has no rules list');
        }

        /** @var mixed $ruleList */
        $ruleList = $document['rules'] ?? null;

        if (!is_array($ruleList)) {
            throw ThreatIntelException::unavailable('rule feed', 'payload has no rules list');
        }

        if (count($ruleList) > $this->maxRules) {
            throw ThreatIntelException::unavailable('rule feed', 'payload exceeds max_rules');
        }

        $rules = [];
        $seen = [];

        foreach (array_keys($ruleList) as $index) {
            /** @var mixed $entry */
            $entry = $ruleList[$index] ?? null;
            $rule = DynamicRegexRule::fromArray($entry);

            if (isset($seen[$rule->getName()])) {
                throw ThreatIntelException::unavailable('rule feed', 'duplicate rule name: ' . $rule->getName());
            }

            $seen[$rule->getName()] = true;
            $rules[] = $rule;
        }

        return $rules;
    }

    public static function base64UrlDecode(string $value): ?string
    {
        $remainder = strlen($value) % 4;

        if ($remainder !== 0) {
            $value .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
