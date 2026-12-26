<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Support\WebAuthn;
use PHPUnit\Framework\TestCase;

class WebAuthnTest extends TestCase
{
    public function testRegistrationAndAssertionRoundTripWithEs256(): void
    {
        $keyOptions = [
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ];
        $certLocations = openssl_get_cert_locations();
        $caFile = '';

        if (isset($certLocations['ini_cafile']) && is_string($certLocations['ini_cafile'])) {
            $caFile = $certLocations['ini_cafile'];
        }

        $opensslConfig = $caFile !== ''
            ? dirname($caFile) . DIRECTORY_SEPARATOR . 'openssl.cnf'
            : '';

        if ($opensslConfig !== '' && is_file($opensslConfig)) {
            $keyOptions['config'] = $opensslConfig;
        }

        $key = openssl_pkey_new($keyOptions);
        $this->assertInstanceOf(\OpenSSLAsymmetricKey::class, $key);

        $details = openssl_pkey_get_details($key);
        $this->assertIsArray($details);
        $ec = $details['ec'] ?? null;
        $this->assertIsArray($ec);
        $xRaw = $ec['x'] ?? null;
        $yRaw = $ec['y'] ?? null;
        $this->assertIsString($xRaw);
        $this->assertIsString($yRaw);
        $x = str_pad($xRaw, 32, "\0", STR_PAD_LEFT);
        $y = str_pad($yRaw, 32, "\0", STR_PAD_LEFT);
        $this->assertSame(32, strlen($x));
        $this->assertSame(32, strlen($y));

        $challenge = WebAuthn::base64UrlEncode('challenge-1');
        $origin = 'https://admin.example.test';
        $rpId = 'admin.example.test';
        $credentialId = random_bytes(16);
        $coseKey = $this->cborMap([
            [1, $this->cborInt(2)],
            [3, $this->cborInt(-7)],
            [-1, $this->cborInt(1)],
            [-2, $this->cborBytes($x)],
            [-3, $this->cborBytes($y)],
        ]);
        $authData = hash('sha256', $rpId, true) . chr(0x41) . pack('N', 0)
            . str_repeat("\0", 16) . pack('n', strlen($credentialId)) . $credentialId . $coseKey;
        $attestation = $this->cborMap([
            ['fmt', $this->cborText('none')],
            ['authData', $this->cborBytes($authData)],
            ['attStmt', $this->cborMap([])],
        ]);
        $registrationClientData = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => $origin,
            'crossOrigin' => false,
        ]);

        $credential = WebAuthn::verifyRegistration(
            WebAuthn::base64UrlEncode($registrationClientData),
            WebAuthn::base64UrlEncode($attestation),
            $challenge,
            $origin,
            $rpId
        );

        $this->assertIsArray($credential);
        $publicKey = $credential['public_key'];
        $this->assertSame(WebAuthn::base64UrlEncode($credentialId), $credential['credential_id']);

        $assertionClientData = (string) json_encode([
            'type' => 'webauthn.get',
            'challenge' => $challenge,
            'origin' => $origin,
            'crossOrigin' => false,
        ]);
        $assertionAuthData = hash('sha256', $rpId, true) . chr(0x01) . pack('N', 1);
        $signed = $assertionAuthData . hash('sha256', $assertionClientData, true);
        $signature = '';
        $signedOk = openssl_sign($signed, $signature, $key, OPENSSL_ALGO_SHA256);
        $this->assertTrue($signedOk);
        $signature = self::requireString($signature);

        $newCounter = WebAuthn::verifyAssertion(
            WebAuthn::base64UrlEncode($assertionClientData),
            WebAuthn::base64UrlEncode($assertionAuthData),
            WebAuthn::base64UrlEncode($signature),
            $publicKey,
            $challenge,
            $origin,
            $rpId,
            0
        );

        $this->assertSame(1, $newCounter);
        $this->assertNull(WebAuthn::verifyAssertion(
            WebAuthn::base64UrlEncode($assertionClientData),
            WebAuthn::base64UrlEncode($assertionAuthData),
            WebAuthn::base64UrlEncode($signature),
            $publicKey,
            'wrong-challenge',
            $origin,
            $rpId,
            0
        ));
        $this->assertNull(WebAuthn::verifyAssertion(
            WebAuthn::base64UrlEncode($assertionClientData),
            WebAuthn::base64UrlEncode($assertionAuthData),
            WebAuthn::base64UrlEncode($signature),
            $publicKey,
            $challenge,
            'https://evil.example',
            $rpId,
            0
        ));
        $this->assertNull(WebAuthn::verifyAssertion(
            WebAuthn::base64UrlEncode($assertionClientData),
            WebAuthn::base64UrlEncode($assertionAuthData),
            WebAuthn::base64UrlEncode($signature),
            $publicKey,
            $challenge,
            $origin,
            $rpId,
            1
        ));
    }

    private static function requireString(mixed $value): string
    {
        if (!is_string($value)) {
            throw new \RuntimeException('Expected a string value.');
        }

        return $value;
    }

    public function testOptionsExposeExpectedShapes(): void
    {
        $challenge = WebAuthn::base64UrlEncode('abc');
        $registration = WebAuthn::registrationOptions('example.com', 'Example', 'user-1', 'admin', $challenge);
        $rp = $registration['rp'] ?? null;
        $user = $registration['user'] ?? null;
        $this->assertIsArray($rp);
        $this->assertIsArray($user);
        $this->assertSame($challenge, $registration['challenge'] ?? null);
        $this->assertSame('example.com', $rp['id'] ?? null);
        $this->assertSame(WebAuthn::base64UrlEncode('user-1'), $user['id'] ?? null);
        $authentication = WebAuthn::authenticationOptions('example.com', $challenge, ['cred-1']);
        $this->assertSame([['type' => 'public-key', 'id' => 'cred-1']], $authentication['allowCredentials'] ?? null);
    }

    public function testRegistrationRequiresTheUserPresenceFlag(): void
    {
        $challenge = WebAuthn::base64UrlEncode('challenge-up');
        $origin = 'https://admin.example.test';
        $rpId = 'admin.example.test';
        $credentialId = random_bytes(16);
        $coseKey = $this->cborMap([
            [1, $this->cborInt(2)],
            [3, $this->cborInt(-7)],
            [-1, $this->cborInt(1)],
            [-2, $this->cborBytes(str_repeat('x', 32))],
            [-3, $this->cborBytes(str_repeat('y', 32))],
        ]);
        $authData = hash('sha256', $rpId, true) . chr(0x40) . pack('N', 0)
            . str_repeat("\0", 16) . pack('n', strlen($credentialId)) . $credentialId . $coseKey;
        $attestation = $this->cborMap([
            ['fmt', $this->cborText('none')],
            ['authData', $this->cborBytes($authData)],
            ['attStmt', $this->cborMap([])],
        ]);
        $clientData = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => $origin,
            'crossOrigin' => false,
        ]);

        $this->assertNull(WebAuthn::verifyRegistration(
            WebAuthn::base64UrlEncode($clientData),
            WebAuthn::base64UrlEncode($attestation),
            $challenge,
            $origin,
            $rpId
        ));
    }

    public function testRegistrationRejectsDeeplyNestedCbor(): void
    {
        $challenge = WebAuthn::base64UrlEncode('challenge-depth');
        $origin = 'https://admin.example.test';
        $rpId = 'admin.example.test';
        $clientData = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => $origin,
            'crossOrigin' => false,
        ]);
        $deep = chr(0x80);

        for ($depth = 0; $depth < 18; $depth++) {
            $deep = chr(0x81) . $deep;
        }

        $attestation = $this->cborMap([['fmt', $deep]]);

        $this->assertNull(WebAuthn::verifyRegistration(
            WebAuthn::base64UrlEncode($clientData),
            WebAuthn::base64UrlEncode($attestation),
            $challenge,
            $origin,
            $rpId
        ));
    }

    public function testRegistrationRejectsOversizedAttestation(): void
    {
        $challenge = WebAuthn::base64UrlEncode('challenge-size');
        $origin = 'https://admin.example.test';
        $rpId = 'admin.example.test';
        $clientData = (string) json_encode([
            'type' => 'webauthn.create',
            'challenge' => $challenge,
            'origin' => $origin,
            'crossOrigin' => false,
        ]);

        $this->assertNull(WebAuthn::verifyRegistration(
            WebAuthn::base64UrlEncode($clientData),
            WebAuthn::base64UrlEncode(str_repeat('a', 70000)),
            $challenge,
            $origin,
            $rpId
        ));
    }

    /**
     * @param list<array{0: int|string, 1: string}> $pairs
     */
    private function cborMap(array $pairs): string
    {
        $out = chr(0xa0 | (count($pairs) & 0x1f));

        foreach ($pairs as [$key, $value]) {
            $out .= is_int($key) ? $this->cborInt($key) : $this->cborText($key);
            $out .= $value;
        }

        return $out;
    }

    private function cborInt(int $value): string
    {
        if ($value >= 0) {
            return chr($value < 24 ? $value : 24) . ($value < 24 ? '' : chr($value & 0xff));
        }

        $value = -1 - $value;

        return chr(0x20 | ($value < 24 ? $value : 24)) . ($value < 24 ? '' : chr($value & 0xff));
    }

    private function cborBytes(string $value): string
    {
        return chr(0x58) . chr(strlen($value) & 0xff) . $value;
    }

    private function cborText(string $value): string
    {
        return chr(0x60 | (strlen($value) & 0x1f)) . $value;
    }
}
