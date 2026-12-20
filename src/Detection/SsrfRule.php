<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SsrfRule extends AbstractRule
{
    public function getName(): string
    {
        return 'ssrf';
    }

    public function getCategory(): string
    {
        return 'ssrf';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/\b(?:gopher|dict|ldap|ldaps|tftp|sftp|jar):\/\//i' => 65,
            '/\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)\b/i' => 75,
            '/\b(?:latest\/meta-data|openstack\/[0-9a-z.-]*metadata|computeMetadata\/v1|instance-data\/|metadata\/instance)\b/i' => 70,
            '/(?:https?|ftp):\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?=[\/?#:]|$)/i' => 55,
            '/(?:https?|ftp):\/\/(?:169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|\[?(?:fc|fd)[0-9a-f]{2}:)/i' => 65,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential SSRF or cloud metadata probe');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
