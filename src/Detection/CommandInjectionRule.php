<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class CommandInjectionRule extends AbstractRule
{
    /**
     * Commands that make a separator, subshell or backtick payload meaningful.
     */
    private const COMMAND_NAMES = 'cat|ls|id|whoami|uname|pwd|wget|curl|nc|ncat|netcat|socat|bash|sh|zsh|ksh|dash|python[0-9.]*|perl|ruby|php[0-9.]*|node|rm|mv|cp|chmod|chown|passwd|ssh|scp|telnet|dd|mkfifo|kill|ps|find|awk|sed|grep|tar|zip|base64|xxd|touch|echo|printf|env|printenv|hostname|ifconfig|ip|netstat|dig|nslookup|ping|openssl|sudo|su|mount|umount|crontab|systemctl|service|powershell(?:\.exe)?|cmd(?:\.exe)?|certutil|bitsadmin|mshta|regsvr32|rundll32|wscript|cscript|tasklist';

    public function getName(): string
    {
        return 'command_injection';
    }

    public function getCategory(): string
    {
        return 'injection';
    }

    public function check(string $value, string $fieldName): array
    {
        $commands = self::COMMAND_NAMES;

        $patterns = [
            '/\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec|assert|create_function)\s*\(/i' => 85,
            '/(?:;|\|\||\||&&|&|\n|\r)\s*(?:' . $commands . ')\b/i' => 75,
            '/\$\(\s*(?:[^\s)$]{0,128}\/)?(?:' . $commands . ')\b/i' => 70,
            '/(?:^|\s)`\s*(?:[^\s`]{0,128}\/)?(?:' . $commands . ')\b[^`]{0,256}`/i' => 60,
            '/\$\{?IFS\}?[^\s$]{0,256}(?:' . $commands . ')\b/i' => 65,
            '/\b(?:powershell|cmd)(?:\.exe)?\s+(?:\/c|-c|-command)\b/i' => 75,
            '/\b(?:wget|curl)\s+https?:\/\/\S+\s*\|\s*(?:sh|bash)\b/i' => 85,
            '/\b(?:nc|ncat|netcat|socat)\b[^|]{0,40}\s+-[a-z]*[ec]/i' => 75,
            '/\/bin\/(?:ba|z|k|da)?sh\b/i' => 70,
            '/\/usr\/bin\/(?:bash|sh|python[0-9.]*|perl|curl|wget|nc)\b/i' => 70,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Potential command injection');

            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
