<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\ThreatIntel;

use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\Ip\SsrfGuard;

/**
 * cURL based transport with a hard timeout, TLS verification, no redirects and
 * an SSRF guard on the destination URL.
 */
final class CurlTransport implements HttpTransportInterface
{
    private readonly SsrfGuard $ssrfGuard;

    public function __construct(
        private readonly string $userAgent = 'PHP-Shield/2.0',
        ?SsrfGuard $ssrfGuard = null
    ) {
        $this->ssrfGuard = $ssrfGuard ?? new SsrfGuard();
    }

    #[\Override]
    public function get(string $url, array $headers, float $timeout): array
    {
        if ($url === '') {
            throw ThreatIntelException::unavailable('http transport', 'URL is empty');
        }

        $addresses = $this->ssrfGuard->resolveSafeUrl($url);

        if (!function_exists('curl_init')) {
            throw ThreatIntelException::unavailable('http transport', 'the curl extension is not available');
        }

        $headerLines = [];

        foreach ($headers as $name => $value) {
            if (preg_match('/^[A-Za-z0-9-]+$/', $name) !== 1 || preg_match('/[\r\n\0]/', $value) === 1) {
                throw ThreatIntelException::unavailable('http transport', 'invalid request header');
            }

            $headerLines[] = $name . ': ' . $value;
        }

        $handle = curl_init();

        if ($handle === false) {
            throw ThreatIntelException::unavailable('http transport', 'curl_init() failed');
        }

        $responseHeaders = [];

        $timeoutMs = max(100, (int) round($timeout * 1000));
        $userAgent = $this->userAgent !== '' ? $this->userAgent : 'PHP-Shield/2.0';
        $parts = parse_url($url);
        $host = is_array($parts) && is_string($parts['host'] ?? null) ? trim($parts['host'], '[]') : '';
        $scheme = is_array($parts) && is_string($parts['scheme'] ?? null) ? strtolower($parts['scheme']) : '';
        $port = is_array($parts) && is_int($parts['port'] ?? null) ? $parts['port'] : ($scheme === 'https' ? 443 : 80);
        $options = [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
            CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_PROXY => '',
            CURLOPT_USERAGENT => $userAgent,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_HEADERFUNCTION => static function ($resource, string $line) use (&$responseHeaders): int {
                $parts = explode(':', $line, 2);

                if (count($parts) === 2) {
                    $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }

                return strlen($line);
            },
        ];

        if ($host !== '' && filter_var($host, FILTER_VALIDATE_IP) === false) {
            $resolve = [];

            foreach ($addresses as $address) {
                $resolve[] = $host . ':' . (string) $port . ':'
                    . (str_contains($address, ':') ? '[' . $address . ']' : $address);
            }

            $options[CURLOPT_RESOLVE] = $resolve;
        }

        curl_setopt_array($handle, $options);

        $body = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $errorNumber = curl_errno($handle);
        $error = curl_error($handle);

        if ($errorNumber !== 0 || !is_string($body)) {
            throw ThreatIntelException::unavailable('http transport', $error !== '' ? $error : 'request failed');
        }

        return ['status' => $status, 'body' => $body, 'headers' => $responseHeaders];
    }
}
