<?php

declare(strict_types=1);

namespace Deynekin\PhpShield\Admin;

/**
 * Native PHP session with hardened cookie defaults.
 */
final class NativeSession implements SessionInterface
{
    /**
     * @param array{name?: string, secure?: bool|null, samesite?: string} $options
     */
    public function __construct(private readonly array $options = [])
    {
    }

    #[\Override]
    public function start(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        // The CLI has no cookies and no headers; keep an in-memory array so
        // tools and tests can exercise the dashboard.
        if (PHP_SAPI === 'cli') {
            if (!isset($_SESSION)) {
                $_SESSION = [];
            }

            return;
        }

        if (headers_sent()) {
            error_log('PHP-Shield NativeSession: session cannot start after headers were sent.');

            return;
        }

        if (@ini_set('session.use_strict_mode', '1') === false) {
            error_log('PHP-Shield NativeSession: session.use_strict_mode could not be enabled.');
        }

        if (@ini_set('session.use_only_cookies', '1') === false) {
            error_log('PHP-Shield NativeSession: session.use_only_cookies could not be enabled.');
        }

        $name = $this->options['name'] ?? 'php_shield_admin';

        if (preg_match('/^[A-Za-z0-9]{1,64}$/', $name) === 1) {
            session_name($name);
        }

        session_set_cookie_params([ // NOSONAR: secure is enabled for HTTPS requests or when admin.cookie_secure overrides it
            'lifetime' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => $this->isSecure(),
            'httponly' => true,
            'samesite' => $this->sameSite(),
        ]);

        if (session_start() === false) {
            error_log('PHP-Shield NativeSession: session_start() failed.');
        }
    }

    #[\Override]
    public function get(string $key, mixed $default = null): mixed
    {
        $this->start();

        return $_SESSION[$key] ?? $default;
    }

    #[\Override]
    public function set(string $key, mixed $value): void
    {
        $this->start();
        $_SESSION = array_replace($_SESSION ?? [], [$key => $value]);
    }

    #[\Override]
    public function remove(string $key): void
    {
        $this->start();
        unset($_SESSION[$key]);
    }

    #[\Override]
    public function regenerate(bool $deleteOld = true): void
    {
        $this->start();

        if (session_status() === PHP_SESSION_ACTIVE && !session_regenerate_id($deleteOld)) {
            throw new \RuntimeException('PHP-Shield NativeSession: session_regenerate_id() failed.');
        }
    }

    #[\Override]
    public function destroy(): void
    {
        $this->start();
        $_SESSION = [];

        if (session_status() === PHP_SESSION_ACTIVE) {
            $params = session_get_cookie_params();

            if (PHP_SAPI !== 'cli' && !headers_sent()) {
                $sessionName = session_name();

                if (is_string($sessionName)) {
                    setcookie($sessionName, '', [
                        'expires' => time() - 42000,
                        'path' => $params['path'],
                        'domain' => $params['domain'],
                        'secure' => $params['secure'],
                        'httponly' => $params['httponly'],
                        'samesite' => $params['samesite'],
                    ]);
                }
            }

            session_destroy();
        }
    }

    /**
     * @return array<string, mixed>
     */
    #[\Override]
    public function all(): array
    {
        $this->start();

        if (!isset($_SESSION)) {
            return [];
        }

        $values = [];

        foreach (array_keys($_SESSION) as $key) {
            /** @var mixed $value */
            $value = $_SESSION[$key] ?? null;
            $values = array_replace($values, [self::sessionKey($key) => $value]);
        }

        return $values;
    }

    private static function sessionKey(int|string $key): string
    {
        return is_string($key) ? $key : (string) $key;
    }

    private function isSecure(): bool
    {
        $secure = $this->options['secure'] ?? null;

        if (is_bool($secure)) {
            return $secure;
        }

        $https = $_SERVER['HTTPS'] ?? null;

        return is_string($https) && $https !== '' && strtolower($https) !== 'off';
    }

    /**
     * @return 'Lax'|'Strict'|'None'
     */
    private function sameSite(): string
    {
        $value = $this->options['samesite'] ?? 'Strict';

        if ($value === 'None') {
            return $this->isSecure() ? 'None' : 'Strict';
        }

        if ($value === 'Lax') {
            return 'Lax';
        }

        return 'Strict';
    }
}
