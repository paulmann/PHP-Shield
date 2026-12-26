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
        ?SsrfGuard $ssrfGuard = null,
        private readonly int $maxResponseBytes = 5 * 1024 * 1024
    ) {
        $this->ssrfGuard = $ssrfGuard ?? new SsrfGuard();
    }

    #[\Override]
    public function get(string $url, array $headers, float $timeout): array
    {
        if ($url === '') {
            throw ThreatIntelException::unavailable('http transport', 'URL is empty');
        }

        $parts = parse_url($url);

        if (!is_array($parts)) {
            throw ThreatIntelException::unavailable('http transport', 'malformed URL');
        }

        /** @var mixed $schemeValue */
        $schemeValue = $parts['scheme'] ?? null;
        $scheme = is_string($schemeValue) ? strtolower($schemeValue) : '';

        if ($scheme !== 'https') {
            throw ThreatIntelException::unavailable('http transport', 'only HTTPS URLs are supported');
        }

        $addresses = $this->ssrfGuard->resolveSafeUrl($url);

        if (!function_exists('curl_init')) {
            throw ThreatIntelException::unavailable('http transport', 'the curl extension is not available');
        }

        $headerLines = [];

        foreach ($headers as $name => $value) {
            if (preg_match('/^[A-Za-z0-9-]+\z/', $name) !== 1 || preg_match('/[\r\n\0]/', $value) === 1) {
                throw ThreatIntelException::unavailable('http transport', 'invalid request header');
            }

            $headerLines[] = $name . ': ' . $value;
        }

        $handle = curl_init();

        if ($handle === false) {
            throw ThreatIntelException::unavailable('http transport', 'curl_init() failed');
        }

        $responseHeaders = [];
        $body = '';
        $state = new class () {
            public bool $tooLarge = false;
        };
        $maxResponseBytes = max(1, $this->maxResponseBytes);

        $timeoutMs = max(100, (int) round($timeout * 1000.0));
        $userAgent = $this->userAgent !== '' ? $this->userAgent : 'PHP-Shield/2.0';
        /** @var mixed $hostValue */
        $hostValue = $parts['host'] ?? null;
        $host = is_string($hostValue) ? trim($hostValue, '[]') : '';
        /** @var mixed $portValue */
        $portValue = $parts['port'] ?? null;
        $port = is_int($portValue) ? $portValue : 443;
        $options = [
            CURLOPT_URL => $url,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
            CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_PROXY => '',
            CURLOPT_USERAGENT => $userAgent,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_WRITEFUNCTION => static function (mixed $resource, string $chunk) use (
                &$body,
                $state,
                $maxResponseBytes
            ): int {
                if (strlen($body) + strlen($chunk) > $maxResponseBytes) {
                    $state->tooLarge = true;

                    return 0;
                }

                $body .= $chunk;

                return strlen($chunk);
            },
            CURLOPT_HEADERFUNCTION => static function (mixed $resource, string $line) use (&$responseHeaders): int {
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

        if (!curl_setopt_array($handle, $options)) {
            throw ThreatIntelException::unavailable('http transport', 'could not configure cURL');
        }

        $result = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $errorNumber = curl_errno($handle);
        $error = curl_error($handle);

        if ($state->tooLarge) {
            throw ThreatIntelException::unavailable('http transport', 'response body exceeds the configured size limit');
        }

        if ($result === false || $errorNumber !== 0) {
            throw ThreatIntelException::unavailable('http transport', $error !== '' ? $error : 'request failed');
        }

        return ['status' => $status, 'body' => $body, 'headers' => $responseHeaders];
    }
}
