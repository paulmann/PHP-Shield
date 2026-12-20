<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Detection\DynamicRegexRule;
use Deynekin\PhpShield\Detection\RuleFeed;
use Deynekin\PhpShield\Exception\ThreatIntelException;
use Deynekin\PhpShield\Tests\Support\FakeTransport;
use PHPUnit\Framework\TestCase;

class RuleFeedTest extends TestCase
{
    public function testSignedFeedIsUpdatedAndVerified(): void
    {
        if (!function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('The sodium extension is required for the signed rule feed.');
        }

        $keys = sodium_crypto_sign_keypair();
        $secret = sodium_crypto_sign_secretkey($keys);
        $public = base64_encode(sodium_crypto_sign_publickey($keys));
        $payload = (string) json_encode([
            'version' => 1,
            'rules' => [[
                'name' => 'feed_test',
                'pattern' => '/evil_feed/i',
                'category' => 'custom',
                'score' => 80,
                'description' => 'Feed test rule',
            ]],
        ]);
        $signature = sodium_crypto_sign_detached($payload, $secret);
        $envelope = (string) json_encode([
            'payload' => rtrim(strtr(base64_encode($payload), '+/', '-_'), '='),
            'signature' => rtrim(strtr(base64_encode($signature), '+/', '-_'), '='),
        ]);
        $cache = sys_get_temp_dir() . '/php-shield-feed-' . bin2hex(random_bytes(4)) . '.json';
        $transport = (new FakeTransport())->respond(200, $envelope);
        $feed = new RuleFeed('https://feed.example/rules.json', $cache, $public, 10, 2.0, $transport);

        try {
            $this->assertSame(1, $feed->update());
            $rules = $feed->rules();
            $this->assertCount(1, $rules);
            $this->assertInstanceOf(DynamicRegexRule::class, $rules[0]);
            $this->assertSame('feed_test', $rules[0]->getName());
            $this->assertTrue($rules[0]->check('evil_feed', 'q')['matched']);
            $this->assertFalse($rules[0]->check('good', 'q')['matched']);
        } finally {
            @unlink($cache);
        }
    }

    public function testTamperedCacheIsRejectedAndIgnored(): void
    {
        if (!function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('The sodium extension is required for the signed rule feed.');
        }

        $keys = sodium_crypto_sign_keypair();
        $public = base64_encode(sodium_crypto_sign_publickey($keys));
        $cache = sys_get_temp_dir() . '/php-shield-feed-bad-' . bin2hex(random_bytes(4)) . '.json';
        file_put_contents($cache, (string) json_encode(['payload' => 'e30', 'signature' => 'AAAA']));
        $feed = new RuleFeed('https://feed.example/rules.json', $cache, $public);

        try {
            $this->assertSame([], $feed->rules());
        } finally {
            @unlink($cache);
        }
    }

    public function testUpdateRejectsUnsignedOrWrongKeyFeed(): void
    {
        if (!function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('The sodium extension is required for the signed rule feed.');
        }

        $keys = sodium_crypto_sign_keypair();
        $other = sodium_crypto_sign_keypair();
        $payload = '{"rules":[]}';
        $signature = sodium_crypto_sign_detached($payload, sodium_crypto_sign_secretkey($other));
        $envelope = (string) json_encode([
            'payload' => rtrim(strtr(base64_encode($payload), '+/', '-_'), '='),
            'signature' => rtrim(strtr(base64_encode($signature), '+/', '-_'), '='),
        ]);
        $cache = sys_get_temp_dir() . '/php-shield-feed-wrongkey-' . bin2hex(random_bytes(4)) . '.json';
        $feed = new RuleFeed(
            'https://feed.example/rules.json',
            $cache,
            base64_encode(sodium_crypto_sign_publickey($keys)),
            10,
            2.0,
            (new FakeTransport())->respond(200, $envelope)
        );

        try {
            $this->expectException(ThreatIntelException::class);
            $feed->update();
        } finally {
            @unlink($cache);
        }
    }
}
