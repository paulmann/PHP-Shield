<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SuspiciousHeaderRule extends AbstractRule
{
    public function getName(): string
    {
        return 'suspicious_header';
    }

    public function getCategory(): string
    {
        return 'headers';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/\b(sqlmap|nikto|nmap|metasploit|burpsuite|acunetix|w3af|nuclei|havij|commix|dalfox|xsstrike)\b/i' => 70,
            '/\b(masscan|zgrab|dirbuster|gobuster|ffuf|wfuzz|feroxbuster|dirsearch|joomscan|wpscan|hydra|patator|openvas|nessus|qualys|zaproxy|libwww-perl)\b/i' => 60,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Suspicious scanner User-Agent or header');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
