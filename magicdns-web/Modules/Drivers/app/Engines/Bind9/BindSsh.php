<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Illuminate\Support\Str;
use Modules\Drivers\Support\DriverException;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Net\SFTP;
use SensitiveParameter;
use Throwable;

/**
 * SSH/SFTP agent of the BIND9 driver (phpseclib 3): the server host key must match the pinned one before the private
 * key is ever used; then it reads/writes the managed files and runs the named-check* tools.
 */
final class BindSsh
{
    private ?SFTP $sftp = null;

    public function __construct(
        private readonly string $host,
        private readonly int $port,
        private readonly string $user,
        #[SensitiveParameter] private readonly string $privateKey,
        private readonly string $pinnedHostKey,
        private readonly int $timeout = 10,
    ) {}

    public function read(string $path): ?string
    {
        $sftp = $this->sftp();
        if (! $sftp->file_exists($path)) {
            return null;
        }
        $content = $sftp->get($path);
        if (! is_string($content)) {
            throw new DriverException(__('SSH: cannot read :path.', ['path' => $path]), retryable: false);
        }

        return $content;
    }

    public function write(string $path, string $content): void
    {
        if (! $this->sftp()->put($path, $content)) {
            throw new DriverException(__('SSH: cannot write :path.', ['path' => $path]), retryable: false);
        }
    }

    /**
     * Missing files are fine (idempotent removal).
     */
    public function delete(string $path): void
    {
        $this->sftp()->delete($path, false);
    }

    /**
     * Runs a command with /usr/sbin and /sbin on PATH (where the named-check* tools live on most distributions).
     *
     * @return array{0: int, 1: string} exit status and output (stdout + stderr, trimmed)
     */
    public function run(string $command): array
    {
        $sftp = $this->sftp();
        $output = $sftp->exec('PATH="$PATH:/usr/sbin:/sbin" '.$command.' 2>&1');

        return [(int) $sftp->getExitStatus(), Str::limit(trim(is_string($output) ? $output : ''), 300)];
    }

    /**
     * Whether the server key (`ssh-ed25519 AAAA…`) matches the pin: a known_hosts/authorized_keys style line containing
     * the same type and key, or its `SHA256:…` fingerprint (as printed by ssh-keygen -l).
     */
    public static function hostKeyMatches(string $serverKey, string $pinned): bool
    {
        [$type, $blob] = array_pad(explode(' ', trim($serverKey)), 2, '');
        $pinned = trim($pinned);
        if ($type === '' || $blob === '' || $pinned === '') {
            return false;
        }

        if (str_starts_with($pinned, 'SHA256:')) {
            return hash_equals('SHA256:'.rtrim(base64_encode(hash('sha256', (string) base64_decode($blob, true), true)), '='), $pinned);
        }

        return preg_match('/(?:^|\s)'.preg_quote($type, '/').'\s+'.preg_quote($blob, '/').'(?:\s|$)/', $pinned) === 1;
    }

    private function sftp(): SFTP
    {
        if ($this->sftp !== null) {
            return $this->sftp;
        }
        if ($this->privateKey === '' || $this->pinnedHostKey === '' || $this->user === '') {
            throw new DriverException(__('SSH access to the BIND server is not configured (user, private key and host key).'), retryable: false);
        }

        try {
            $sftp = new SFTP($this->host, $this->port, $this->timeout);
            $serverKey = $sftp->getServerPublicHostKey();
        } catch (Throwable $e) {
            throw new DriverException(__('SSH connection failed: :error', ['error' => Str::limit($e->getMessage(), 200)]));
        }

        if (! is_string($serverKey) || ! self::hostKeyMatches($serverKey, $this->pinnedHostKey)) {
            throw new DriverException(__('SSH host key of the BIND server does not match the pinned key.'), retryable: false);
        }

        try {
            $key = PublicKeyLoader::loadPrivateKey($this->privateKey);
        } catch (Throwable) {
            throw new DriverException(__('SSH private key could not be loaded.'), retryable: false);
        }

        try {
            $loggedIn = $sftp->login($this->user, $key);
        } catch (Throwable $e) {
            throw new DriverException(__('SSH connection failed: :error', ['error' => Str::limit($e->getMessage(), 200)]));
        }
        if (! $loggedIn) {
            throw new DriverException(__('SSH login refused for user :user.', ['user' => $this->user]), retryable: false);
        }

        return $this->sftp = $sftp;
    }
}
