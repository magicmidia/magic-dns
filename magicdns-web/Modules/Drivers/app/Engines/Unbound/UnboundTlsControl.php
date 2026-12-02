<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Unbound;

use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;

/**
 * The remote-control protocol of Unbound (`control-enable`, TLS with client certificate on port 8953): after the
 * handshake the client writes `UBCT1 <command>\n` and reads the answer until the server closes. The server
 * certificate is pinned (`unbound_server.pem` used as the only CA, peer name `unbound`, as unbound-control does).
 */
final class UnboundTlsControl implements UnboundControl
{
    private const int MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

    public function run(DriverConnection $connection, string $command): string
    {
        if (preg_match('/[\r\n]/', $command) === 1) {
            throw new DriverException(__('Invalid unbound-control command.'), retryable: false);
        }

        [$host, $port] = self::hostPort((string) $connection->endpoint);
        $files = [];
        foreach (['server_cert', 'control_cert', 'control_key'] as $field) {
            $pem = trim((string) $connection->credential($field, ''));
            if ($pem === '') {
                throw new DriverException(__('The :field credential is required.', ['field' => $field]), retryable: false);
            }
            $files[$field] = (string) tempnam(sys_get_temp_dir(), 'ubc');
            file_put_contents($files[$field], $pem);
        }

        try {
            $context = stream_context_create(['ssl' => [
                'cafile' => $files['server_cert'],
                'local_cert' => $files['control_cert'],
                'local_pk' => $files['control_key'],
                'peer_name' => 'unbound',
                'verify_peer' => true,
                'verify_peer_name' => true,
                'allow_self_signed' => true,
            ]]);
            $errno = 0;
            $error = '';
            $timeout = (int) config('drivers.http_timeout', 5);
            $socket = @stream_socket_client("tls://{$host}:{$port}", $errno, $error, $timeout, STREAM_CLIENT_CONNECT, $context);
            if ($socket === false) {
                throw new DriverException(__('unbound-control connection failed: :error', ['error' => $error !== '' ? $error : 'TLS']));
            }
            stream_set_timeout($socket, $timeout);
            fwrite($socket, 'UBCT1 '.$command."\n");
            $output = (string) stream_get_contents($socket, self::MAX_RESPONSE_BYTES);
            fclose($socket);
        } finally {
            array_map('unlink', $files);
        }

        if (str_starts_with($output, 'error')) {
            throw new DriverException(__('unbound-control :command failed: :error', ['command' => strtok($command, ' '), 'error' => trim($output)]), retryable: false);
        }

        return $output;
    }

    /**
     * `host[:port]` (default 8953), resolved and checked by the SSRF guard.
     *
     * @return array{0: string, 1: int}
     */
    private static function hostPort(string $endpoint): array
    {
        $value = trim($endpoint);
        [$host, $port] = match (true) {
            preg_match('/^\[([^\]]+)\](?::(\d+))?$/', $value, $m) === 1 => [$m[1], (int) (($m[2] ?? '') ?: 8953)],
            substr_count($value, ':') === 1 => [explode(':', $value)[0], (int) explode(':', $value)[1]],
            default => [$value, 8953],
        };
        if ($host === '') {
            throw new DriverException(__('The node has no endpoint.'), retryable: false);
        }
        $ip = DriverHttp::safeHost(strtolower($host));

        return [str_contains($ip, ':') ? "[{$ip}]" : $ip, $port];
    }
}
