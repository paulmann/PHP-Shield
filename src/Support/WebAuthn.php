<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Support;

/**
 * Minimal WebAuthn/passkey server-side verifier (ES256 and RS256).
 * Attestation statements are not validated at registration; the ceremony
 * still proves possession of the credential key at authentication time.
 */
final class WebAuthn
{
    private const MAX_CBOR_DEPTH = 16;

    private const MAX_ATTESTATION_BYTES = 65536;

    private const MAX_CLIENT_DATA_BYTES = 16384;

    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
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

    /**
     * @return array<string, mixed>
     */
    public static function registrationOptions(
        string $rpId,
        string $rpName,
        string $userId,
        string $userName,
        string $challenge
    ): array {
        return [
            'challenge' => $challenge,
            'rp' => ['id' => $rpId, 'name' => $rpName],
            'user' => ['id' => self::base64UrlEncode($userId), 'name' => $userName, 'displayName' => $userName],
            'pubKeyCredParams' => [
                ['type' => 'public-key', 'alg' => -7],
                ['type' => 'public-key', 'alg' => -257],
            ],
            'timeout' => 60000,
            'attestation' => 'none',
            'authenticatorSelection' => ['residentKey' => 'preferred', 'userVerification' => 'preferred'],
        ];
    }

    /**
     * @param list<string> $credentialIds base64url credential ids
     * @return array<string, mixed>
     */
    public static function authenticationOptions(string $rpId, string $challenge, array $credentialIds = []): array
    {
        $allow = [];

        foreach ($credentialIds as $id) {
            $allow[] = ['type' => 'public-key', 'id' => $id];
        }

        return [
            'challenge' => $challenge,
            'rpId' => $rpId,
            'timeout' => 60000,
            'userVerification' => 'preferred',
            'allowCredentials' => $allow,
        ];
    }

    /**
     * @return array{credential_id: string, public_key: string, sign_count: int}|null
     */
    public static function verifyRegistration(
        string $clientDataJsonBase64,
        string $attestationObjectBase64,
        string $expectedChallenge,
        string $expectedOrigin,
        string $expectedRpId
    ): ?array {
        $clientDataJson = self::base64UrlDecode($clientDataJsonBase64);
        $attestationObject = self::base64UrlDecode($attestationObjectBase64);

        if ($clientDataJson === null || $attestationObject === null
            || strlen($clientDataJson) > self::MAX_CLIENT_DATA_BYTES
            || strlen($attestationObject) > self::MAX_ATTESTATION_BYTES
        ) {
            return null;
        }

        if (self::clientData($clientDataJson, 'webauthn.create', $expectedChallenge, $expectedOrigin) === null) {
            return null;
        }

        $decoded = self::cborDecodeItem($attestationObject, 0);

        if ($decoded === null) {
            return null;
        }

        [$attestation, $offset] = $decoded;

        if ($offset !== strlen($attestationObject) || !is_array($attestation)) {
            return null;
        }

        $authData = $attestation['authData'] ?? null;

        if (!is_string($authData) || !is_string($attestation['fmt'] ?? null)) {
            return null;
        }

        $parsed = self::parseAuthData($authData, $expectedRpId);

        if ($parsed === null || ($parsed['flags'] & 0x41) !== 0x41) {
            return null;
        }

        if (strlen($authData) < 55) {
            return null;
        }

        $length = 37 + 16;
        $credentialIdLength = unpack('n', substr($authData, $length, 2));
        $credentialIdSize = is_array($credentialIdLength) ? ($credentialIdLength[1] ?? null) : null;

        if (!is_int($credentialIdSize)) {
            return null;
        }

        $length += 2;

        if ($credentialIdSize < 1 || $credentialIdSize > 1023 || strlen($authData) < $length + $credentialIdSize) {
            return null;
        }

        $credentialId = substr($authData, $length, $credentialIdSize);
        $coseStart = $length + $credentialIdSize;
        $coseDecoded = self::cborDecodeItem($authData, $coseStart);

        if ($coseDecoded === null) {
            return null;
        }

        [$coseKey, $coseEnd] = $coseDecoded;

        if (!is_array($coseKey) || self::coseToPem($coseKey) === null) {
            return null;
        }

        return [
            'credential_id' => self::base64UrlEncode($credentialId),
            'public_key' => self::base64UrlEncode(substr($authData, $coseStart, $coseEnd - $coseStart)),
            'sign_count' => $parsed['sign_count'],
        ];
    }

    public static function verifyAssertion(
        string $clientDataJsonBase64,
        string $authenticatorDataBase64,
        string $signatureBase64,
        string $publicKeyBase64,
        string $expectedChallenge,
        string $expectedOrigin,
        string $expectedRpId,
        int $storedSignCount
    ): ?int {
        $clientDataJson = self::base64UrlDecode($clientDataJsonBase64);
        $authData = self::base64UrlDecode($authenticatorDataBase64);
        $signature = self::base64UrlDecode($signatureBase64);
        $coseRaw = self::base64UrlDecode($publicKeyBase64);

        if ($clientDataJson === null || $authData === null || $signature === null || $coseRaw === null
            || strlen($clientDataJson) > self::MAX_CLIENT_DATA_BYTES
            || strlen($authData) > self::MAX_CLIENT_DATA_BYTES
            || strlen($signature) > 1024
            || strlen($coseRaw) > 4096
        ) {
            return null;
        }

        if (self::clientData($clientDataJson, 'webauthn.get', $expectedChallenge, $expectedOrigin) === null) {
            return null;
        }

        $parsed = self::parseAuthData($authData, $expectedRpId);

        if ($parsed === null || ($parsed['flags'] & 0x01) === 0) {
            return null;
        }

        if ($storedSignCount > 0 && $parsed['sign_count'] <= $storedSignCount) {
            return null;
        }

        $decoded = self::cborDecodeItem($coseRaw, 0);

        if ($decoded === null) {
            return null;
        }

        [$coseKey, $offset] = $decoded;

        if ($offset !== strlen($coseRaw) || !is_array($coseKey)) {
            return null;
        }

        $pem = self::coseToPem($coseKey);

        if ($pem === null) {
            return null;
        }

        if (!function_exists('openssl_verify')) {
            return null;
        }

        $signed = $authData . hash('sha256', $clientDataJson, true);

        return openssl_verify($signed, $signature, $pem, OPENSSL_ALGO_SHA256) === 1 ? $parsed['sign_count'] : null;
    }

    /**
     * @return array{flags: int, sign_count: int}|null
     */
    private static function parseAuthData(string $authData, string $rpId): ?array
    {
        if (strlen($authData) < 37 || !hash_equals(hash('sha256', $rpId, true), substr($authData, 0, 32))) {
            return null;
        }

        $flags = ord($authData[32]);
        $counter = unpack('N', substr($authData, 33, 4));
        $signCount = is_array($counter) ? ($counter[1] ?? null) : null;

        if (!is_int($signCount)) {
            return null;
        }

        return ['flags' => $flags, 'sign_count' => $signCount];
    }

    private static function clientData(string $json, string $type, string $challenge, string $origin): ?string
    {
        $data = json_decode($json, true, 8);

        if (!is_array($data) || ($data['type'] ?? null) !== $type) {
            return null;
        }

        $challengeValue = $data['challenge'] ?? null;

        if (!is_string($challengeValue) || !hash_equals($challenge, $challengeValue)) {
            return null;
        }

        $originValue = $data['origin'] ?? null;

        if (!is_string($originValue)) {
            return null;
        }

        if (strtolower(rtrim($originValue, '/')) !== strtolower(rtrim($origin, '/'))) {
            return null;
        }

        if (($data['crossOrigin'] ?? false) === true) {
            return null;
        }

        return $json;
    }

    /**
     * @param array<array-key, mixed> $key
     */
    private static function coseToPem(array $key): ?string
    {
        /** @var mixed $kty */
        $kty = $key[1] ?? null;
        /** @var mixed $alg */
        $alg = $key[3] ?? null;

        if ($kty === 2 && $alg === -7 && ($key[-1] ?? null) === 1) {
            $x = $key[-2] ?? null;
            $y = $key[-3] ?? null;

            if (!is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) {
                return null;
            }

            $prefix = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200');

            if ($prefix === false) {
                return null;
            }

            return self::pem($prefix . "\x04" . $x . $y);
        }

        if ($kty === 3 && $alg === -257) {
            $n = $key[-1] ?? null;
            $e = $key[-2] ?? null;

            if (!is_string($n) || !is_string($e) || strlen($n) < 256) {
                return null;
            }

            $exponent = ltrim($e, "\0");

            if ($exponent === '' || strlen($exponent) > 8
                || (ord($exponent[strlen($exponent) - 1]) & 1) === 0
                || (strlen($exponent) === 1 && ord($exponent[0]) <= 1)
            ) {
                return null;
            }

            if ((ord($n[strlen($n) - 1]) & 1) === 0) {
                return null;
            }

            $prefix = hex2bin('300d06092a864886f70d0101010500');

            if ($prefix === false) {
                return null;
            }

            $rsa = self::derSequence(self::derInteger($n) . self::derInteger($exponent));
            $der = self::derSequence($prefix . self::derBitString($rsa));

            return self::pem($der);
        }

        return null;
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function derLength(int $length): string
    {
        if ($length < 0) {
            throw new \InvalidArgumentException('Negative DER length.');
        }

        if ($length < 0x80) {
            return chr($length & 0x7f);
        }

        $bytes = '';

        while ($length > 0) {
            $bytes = chr($length & 0xff) . $bytes;
            $length >>= 8;
        }

        return chr(0x80 | (strlen($bytes) & 0x7f)) . $bytes;
    }

    private static function derInteger(string $value): string
    {
        $value = ltrim($value, "\0");

        if ($value === '') {
            $value = "\0";
        }

        if ((ord($value[0]) & 0x80) !== 0) {
            $value = "\0" . $value;
        }

        return "\x02" . self::derLength(strlen($value)) . $value;
    }

    private static function derSequence(string $value): string
    {
        return "\x30" . self::derLength(strlen($value)) . $value;
    }

    private static function derBitString(string $value): string
    {
        $value = "\0" . $value;

        return "\x03" . self::derLength(strlen($value)) . $value;
    }

    /**
     * @return array{0: mixed, 1: int}|null
     */
    private static function cborDecodeItem(string $data, int $offset, int $depth = 0): ?array
    {
        if ($depth > self::MAX_CBOR_DEPTH || $offset < 0 || $offset >= strlen($data)) {
            return null;
        }

        $initial = ord($data[$offset++]);
        $major = $initial >> 5;
        $additional = $initial & 0x1f;

        if ($additional < 24) {
            $length = $additional;
        } elseif ($additional === 24) {
            if ($offset + 1 > strlen($data)) {
                return null;
            }

            $length = ord($data[$offset++]);
        } elseif ($additional === 25) {
            if ($offset + 2 > strlen($data)) {
                return null;
            }

            $unpacked = unpack('n', substr($data, $offset, 2));
            /** @var mixed $length */
            $length = is_array($unpacked) ? ($unpacked[1] ?? null) : null;
            $offset += 2;
        } elseif ($additional === 26) {
            if ($offset + 4 > strlen($data)) {
                return null;
            }

            $unpacked = unpack('N', substr($data, $offset, 4));
            /** @var mixed $length */
            $length = is_array($unpacked) ? ($unpacked[1] ?? null) : null;
            $offset += 4;
        } else {
            return null;
        }

        if (!is_int($length) || $length < 0) {
            return null;
        }

        if ($major === 0) {
            return [$length, $offset];
        }

        if ($major === 1) {
            return [-1 - $length, $offset];
        }

        if ($major === 2 || $major === 3) {
            if ($length > strlen($data) - $offset) {
                return null;
            }

            $value = substr($data, $offset, $length);

            if ($major === 3 && !mb_check_encoding($value, 'UTF-8')) {
                return null;
            }

            return [$value, $offset + $length];
        }

        if ($major === 4) {
            if ($length > 64) {
                return null;
            }

            /** @var list<mixed> $items */
            $items = [];

            for ($index = 0; $index < $length; $index++) {
                $item = self::cborDecodeItem($data, $offset, $depth + 1);

                if ($item === null) {
                    return null;
                }

                $items = array_merge($items, [$item[0]]);
                $offset = $item[1];
            }

            return [$items, $offset];
        }

        if ($major === 5) {
            if ($length > 64) {
                return null;
            }

            /** @var array<array-key, mixed> $map */
            $map = [];

            for ($index = 0; $index < $length; $index++) {
                $key = self::cborDecodeItem($data, $offset, $depth + 1);
                $value = $key === null ? null : self::cborDecodeItem($data, $key[1], $depth + 1);

                if ($key === null || $value === null) {
                    return null;
                }

                /** @var mixed $mapKey */
                $mapKey = $key[0];

                if (!is_int($mapKey) && !is_string($mapKey)) {
                    return null;
                }

                $map = array_replace($map, [$mapKey => $value[0]]);
                $offset = $value[1];
            }

            return [$map, $offset];
        }

        if ($major === 7) {
            return match ($additional) {
                20 => [false, $offset],
                21 => [true, $offset],
                22 => [null, $offset],
                default => null,
            };
        }

        return null;
    }
}
