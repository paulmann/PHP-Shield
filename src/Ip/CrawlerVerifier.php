<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Ip;

use Deynekin\PhpShield\ThreatIntel\ReputationCacheInterface;

/**
 * Forward-confirmed reverse DNS verification for major search/preview crawlers.
 *
 * The declared User-Agent is untrusted; a crawler identity is trusted only
 * when the PTR record of the address ends in one of the operator's published
 * domains AND that hostname resolves forward to the same address. Results are
 * cached so repeated requests from a verified crawler do not repeat DNS.
 */
final class CrawlerVerifier
{
    private const array CRAWLERS = [
        'googlebot' => [
            'label' => 'Google',
            'domains' => ['googlebot.com', 'google.com'],
            'pattern' => '/\bgooglebot(?:-[\w-]+)?\b/i',
        ],
        'bingbot' => [
            'label' => 'Bing',
            'domains' => ['search.msn.com', 'bing.com'],
            'pattern' => '/\bbingbot\b/i',
        ],
        'yandexbot' => [
            'label' => 'Yandex',
            'domains' => ['yandex.ru', 'yandex.com', 'yandex.net'],
            'pattern' => '/\b(?:yandexbot|yandeximages|yandexaccessibilitybot)\b/i',
        ],
        'baiduspider' => [
            'label' => 'Baidu',
            'domains' => ['baidu.com', 'baidu.jp'],
            'pattern' => '/\bbaiduspider\b/i',
        ],
        'duckduckbot' => [
            'label' => 'DuckDuckGo',
            'domains' => ['duckduckgo.com'],
            'pattern' => '/\bduckduckbot\b/i',
        ],
        'applebot' => [
            'label' => 'Apple',
            'domains' => ['apple.com'],
            'pattern' => '/\bapplebot\b/i',
        ],
        'facebookexternalhit' => [
            'label' => 'Facebook',
            'domains' => ['facebook.com', 'tfbnw.net'],
            'pattern' => '/\bfacebookexternalhit\b/i',
        ],
        'telegrambot' => [
            'label' => 'Telegram',
            'domains' => ['telegram.org'],
            'pattern' => '/\btelegrambot\b/i',
        ],
        'twitterbot' => [
            'label' => 'Twitter',
            'domains' => ['twitter.com', 'x.com'],
            'pattern' => '/\btwitterbot\b/i',
        ],
    ];

    public function __construct(
        private readonly DnsResolverInterface $resolver,
        private readonly ?ReputationCacheInterface $cache = null,
        private readonly int $cacheTtl = 3600
    ) {
    }

    /**
     * @return array{name: string, label: string, domains: list<string>}|null
     */
    public function identify(string $userAgent): ?array
    {
        if (trim($userAgent) === '') {
            return null;
        }

        foreach (self::CRAWLERS as $name => $entry) {
            if (preg_match($entry['pattern'], $userAgent) === 1) {
                return ['name' => $name, 'label' => $entry['label'], 'domains' => $entry['domains']];
            }
        }

        return null;
    }

    /**
     * Returns null when the User-Agent does not claim to be a known crawler,
     * true when FCrDNS confirms the identity, and false when it does not.
     */
    public function verify(string $ip, string $userAgent): ?bool
    {
        $identity = $this->identify($userAgent);

        if ($identity === null) {
            return null;
        }

        $canonicalIp = self::canonicalIp($ip);

        if ($canonicalIp === null || !SsrfGuard::isPublicIp($canonicalIp)) {
            return false;
        }

        $cacheKey = 'crawler:' . $identity['name'] . ':' . $canonicalIp;

        if ($this->cache !== null) {
            /** @var mixed $cached */
            $cached = $this->cache->get($cacheKey);

            if (is_bool($cached)) {
                return $cached;
            }
        }

        $result = $this->verifyDns($canonicalIp, $identity['domains']);

        if ($result === null) {
            return false;
        }

        if ($this->cache !== null) {
            $this->cache->set($cacheKey, $result, max(1, $this->cacheTtl));
        }

        return $result;
    }

    public function isVerified(string $ip, string $userAgent): bool
    {
        return $this->verify($ip, $userAgent) === true;
    }

    /**
     * @param list<string> $domains
     * @return bool|null null when DNS failed transiently and the answer must not be cached
     */
    private function verifyDns(string $ip, array $domains): ?bool
    {
        $host = $this->resolver->reverse($ip);

        if ($host === null || $host === '') {
            return null;
        }

        $host = strtolower(rtrim($host, '.'));

        if (!self::hostMatches($host, $domains)) {
            return false;
        }

        $forward = $this->resolver->forward($host);

        if ($forward === []) {
            return null;
        }

        foreach ($forward as $forwardIp) {
            if (self::canonicalIp($forwardIp) === $ip) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<string> $domains
     */
    private static function hostMatches(string $host, array $domains): bool
    {
        foreach ($domains as $domain) {
            $domain = strtolower($domain);

            if ($host === $domain || str_ends_with($host, '.' . $domain)) {
                return true;
            }
        }

        return false;
    }

    private static function canonicalIp(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = @inet_pton($ip);

        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
            $mapped = @inet_ntop(substr($packed, 12));

            return $mapped !== false ? $mapped : null;
        }

        $canonical = @inet_ntop($packed);

        return $canonical !== false ? $canonical : null;
    }
}
