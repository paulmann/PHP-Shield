<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Tests;

use Deynekin\PhpShield\Support\PasswordHasher;
use Deynekin\PhpShield\Support\PasswordPolicy;
use PHPUnit\Framework\TestCase;

class PasswordPolicyTest extends TestCase
{
    public function testRejectsWeakAndCommonPasswords(): void
    {
        $policy = new PasswordPolicy();
        $problems = $policy->validate('password');

        $this->assertNotEmpty($problems);
        $this->assertFalse($policy->isAcceptable('password123'));
    }

    public function testAcceptsStrongPassphrase(): void
    {
        $policy = new PasswordPolicy();

        $this->assertSame([], $policy->validate('Correct-Horse-42!'));
        $this->assertTrue($policy->isAcceptable('Correct-Horse-42!'));
        $this->assertGreaterThan($policy->score('password'), $policy->score('Correct-Horse-42!'));
    }

    public function testRejectsUsernameInsidePassword(): void
    {
        $policy = new PasswordPolicy();

        $this->assertContains('Password must not contain the username.', $policy->validate('Admin-Secure-42!', 'admin'));
    }

    public function testPasswordHasherRoundTrip(): void
    {
        $hash = PasswordHasher::hash('Correct-Horse-42!');

        $this->assertNotSame('Correct-Horse-42!', $hash);
        $this->assertTrue(PasswordHasher::verify('Correct-Horse-42!', $hash));
        $this->assertFalse(PasswordHasher::verify('wrong', $hash));
        $this->assertFalse(PasswordHasher::needsRehash($hash));
    }
}
