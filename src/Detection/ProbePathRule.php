<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Detection;

class ProbePathRule extends AbstractRule
{
    public function getName(): string
    {
        return 'probe_path';
    }

    public function getCategory(): string
    {
        return 'probe';
    }

    public function check(string $value, string $fieldName): array
    {
        $patterns = [
            '/(?:^|\/)(?:\.env|\.git(?:\/|$)|\.svn(?:\/|$)|\.hg(?:\/|$)|\.aws(?:\/|$)|\.ssh(?:\/|$)|\.DS_Store|\.bash_history)(?:[\/?#]|$)/i' => 60,
            '/(?:^|\/)(?:config\.php\.bak|database\.sql|dump\.sql|backup\.sql)(?:$|[?#])/i' => 55,
            '/(?:^|\/)(?:shell\.php|webshell\.php|r57\.php|c99\.php)(?:[\/?#]|$)/i' => 60,
            '/(?:^|\/)(?:actuator|solr|console|manager\/html|jmx-console|invoker\/JMXInvokerServlet|server-status)(?:[\/?#]|$)/i' => 50,
            '/(?:^|\/)(?:phpmyadmin|pma|myadmin|adminer|adminer\.php)(?:[\/?#]|$)/i' => 40,
            '/(?:^|\/)(?:wp-admin|wp-login\.php|xmlrpc\.php|wp-config\.php|wp-content\/|wp-includes\/|wp-json\/wp\/v2\/users)(?:[\/?#]|$)/i' => 25,
            '/(?:^|\/)(?:cgi-bin|boaform|setup\.cgi)(?:\/|$)/i' => 35,
            '/(?:^|\/)(?:phpinfo\.php|info\.php|test\.php|cmd\.php)(?:[\/?#]|$)/i' => 30,
        ];

        foreach ($patterns as $pattern => $score) {
            $result = $this->match($pattern, $value, $fieldName, $score, 'Scanner probe path');
            if ($result['matched']) {
                return $result;
            }
        }

        return ['matched' => false];
    }
}
