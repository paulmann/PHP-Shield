<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SsrfRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)\b/i' => 75,
        '/\b(?:latest\/meta-data|openstack\/[0-9a-z.-]*metadata|computeMetadata\/v1|instance-data|metadata\/instance)\b/i' => 70,
        '/\b(?:gopher|dict|ldap|ldaps|tftp|sftp|jar):\/\//i' => 65,
        '/(?:https?|ftp):\/\/(?:169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|\[?(?:fc|fd)[0-9a-f]{2}:)/i' => 65,
        '/(?:https?|ftp):\/\/(?:0x[0-9a-f]+(?:\.[0-9a-f]+){0,3}|\d{8,10}|127\.0\.0\.1\.xip\.io)(?=[\/?#:]|$)/i' => 60,
        '/(?:https?|ftp):\/\/\[?::ffff:(?:127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})\]?(?=[\/?#:]|$)/i' => 65,
        '/(?:https?|ftp):\/\/(?:127(?:\.\d{1,3}){1,3}|0|0177(?:\.\d{1,3}){3}|0x7f(?:\.[0-9a-f]+){0,3})(?=[\/?#:]|$)/i' => 60,
        '/(?:https?|ftp):\/\/(?:127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})\.(?:nip\.io|xip\.io|sslip\.io)(?=[\/?#:]|$)/i' => 60,
        '/(?:https?|ftp):\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?=[\/?#:]|$)/i' => 55,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'ssrf';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'ssrf';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Potential SSRF or cloud metadata probe');
    }
}
