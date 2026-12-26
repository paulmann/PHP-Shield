<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class SuspiciousHeaderRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/\b(?:sqlmap|nikto|nmap|nmap scripting engine|metasploit|burpsuite|acunetix|w3af|nuclei|havij|commix|dalfox|xsstrike)(?=\/|\s+v?\d|\)|;|$)/i' => 70,
        '/\b(?:masscan|zgrab|dirbuster|gobuster|ffuf|wfuzz|feroxbuster|dirsearch|joomscan|wpscan|hydra|patator|openvas|nessus|qualys|zaproxy|libwww-perl)(?=\/|\s+v?\d|\)|;|$)/i' => 60,
    ];

    private const array HEADER_FIELDS = [
        'user-agent',
        'referer',
        'origin',
        'cookie',
        'x-forwarded-for',
        'x-real-ip',
        'content-type',
        'content-length',
    ];

    #[\Override]
    public function getName(): string
    {
        return 'suspicious_header';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'headers';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        $normalizedField = strtolower($fieldName);

        if (!in_array($normalizedField, self::HEADER_FIELDS, true)
            && !str_starts_with($normalizedField, 'http_')
            && !str_starts_with($normalizedField, 'content-')
        ) {
            return ['matched' => false];
        }

        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Suspicious scanner User-Agent or header');
    }
}
