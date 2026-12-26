<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class ProbePathRule extends AbstractRule
{
    /**
     * @var array<string, int>
     */
    private const array PATTERNS = [
        '/(?:^|\/)(?:\.env|\.git|\.svn|\.hg|\.aws|\.ssh|\.DS_Store|\.bash_history)(?:[\/?#]|$)/i' => 60,
        '/(?:^|\/)(?:shell\.php|webshell\.php|r57\.php|c99\.php)(?:[\/?#]|$)/i' => 60,
        '/(?:^|\/)(?:config\.php\.bak|database\.sql|dump\.sql|backup\.sql)(?:[\/?#]|$)/i' => 55,
        '/(?:^|\/)(?:actuator|solr|console|manager\/html|jmx-console|invoker\/JMXInvokerServlet|server-status)(?:[\/?#]|$)/i' => 50,
        '/(?:^|\/)(?:phpmyadmin|pma|myadmin|adminer|adminer\.php)(?:[\/?#]|$)/i' => 40,
        '/(?:^|\/)(?:cgi-bin|boaform|setup\.cgi)(?:[\/?#]|$)/i' => 35,
        '/(?:^|\/)(?:phpinfo\.php|info\.php|test\.php|cmd\.php)(?:[\/?#]|$)/i' => 30,
        '/(?:^|\/)(?:wp-admin|wp-login\.php|xmlrpc\.php|wp-config\.php|wp-content|wp-includes|wp-json\/wp\/v2\/users)(?:[\/?#]|$)/i' => 25,
    ];

    #[\Override]
    public function getName(): string
    {
        return 'probe_path';
    }

    #[\Override]
    public function getCategory(): string
    {
        return 'probe';
    }

    #[\Override]
    public function check(string $value, string $fieldName): array
    {
        return $this->matchHighest(self::PATTERNS, $value, $fieldName, 'Scanner probe path');
    }
}
